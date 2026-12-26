"""Synthetic local fixtures only. Runs against both supported database adapters."""
import json
import os
import secrets
import time
import unittest
from unittest.mock import patch

from tests import test_operations
from app import create_app
from collectors.log_shipper import mask


def rule():
    return dict(name='SSH failures', severity='High', enabled=True, risk=87, technique='T1110',
                threshold=2, seconds=60, key='account', groups=dict(mode='AND',items=[
                    dict(mode='OR',items=[dict(field='source',op='is',value='linux'),
                                          dict(field='source',op='is',value='json')]),
                    dict(mode='AND',items=[dict(field='kind',op='is',value='failure'),
                                           dict(field='hostname',op='starts with',value='lab')])]))


class Phase8(unittest.TestCase):
    login = test_operations.Operations.login

    def setUp(self):
        test_operations.Operations.setUp(self)
        self.collector = {'Authorization':'Bearer '+os.environ['SX_COLLECTOR']}
        self.key = secrets.token_bytes(32)
        self.now = int(time.time())-100

    def event(self, n=0, name='protected', ts=None):
        return mask('json',json.dumps(dict(kind='failure',ts=ts or self.now+n,
                    account=name,ip='192.0.2.8')),None,self.key,n)

    def send(self, events, source='json', headers=None, scheme='https'):
        return self.client.post('/api/ingest',base_url=scheme+'://localhost', headers=headers or self.collector,
            json=dict(source=source,sensor='lab-1',events=events,rejected=0))

    def save(self, spec, version=0, headers=None, sim=0):
        return self.client.patch(f'/api/builder?simulated={sim}',headers=headers or self.admin,
                                 json=dict(rule=spec,version=version))

    def get(self, path, sim=0):
        return self.client.get('/api/'+path+('?simulated=' if '?' not in path else '&simulated=')+str(sim),
                               headers=self.viewer).json

    def run_lab(self, scenario, role=None, sim=1):
        return self.client.post('/api/lab?simulated='+str(sim),headers=role or self.analyst,
                                json={'scenario':scenario})

    def reset(self, run, role=None):
        return self.client.post('/api/lab/reset?simulated=1',headers=role or self.admin,json={'run':run})

    def test_ingestion(self):
        access = '192.0.2.8 - protected [01/Mar/2024:00:00:00 +0000] "GET /.env?private=foo HTTP/1.1" 403 0'
        fixtures = [('apache',access,'web_probe'),('nginx',access.replace('.env','docs'),'web'),
                    ('syslog','Mar  1 00:00:00 private daemon: message','system'),
                    ('linux','2024-03-01T00:00:00Z private sshd[5]: Failed password for protected from 192.0.2.8 port 10','failure'),
                    ('linux','Mar  1 00:00:00 private sudo: protected : NOT in sudoers','privilege')]
        for source,line,kind in fixtures:
            event = mask(source,line,2024,self.key,0)
            self.assertEqual(event['kind'],kind)
            self.assertEqual(event['ts'],1709251200)
            self.assertEqual(self.send([event,event],source).json,dict(accepted=1,duplicates=1))
            self.assertEqual(self.send([event],source).json['duplicates'],1)
        self.assertEqual(self.send([self.event()]).status_code,200)
        data = self.get('dashboard')
        self.assertEqual(data['total'],6)
        for value in ['private','protected','192.0.2.8','.env']:
            self.assertNotIn(value,json.dumps(data))
        self.assertEqual(len(self.get('health')['feeds']),5)
        self.assertFalse(self.get('health',1)['feeds'])
        for source in ('linux','apache','nginx','syslog','json'):
            result=self.client.post('/api/hunt?simulated=0',headers=self.viewer,
                                    json=dict(page=1,filters=dict(source=source)))
            self.assertEqual({e['source'] for e in result.json['events']},{source})

    def test_validation_and_limits(self):
        self.assertEqual(self.client.post('/api/ingest',json={}).status_code,401)
        for headers in (self.viewer,self.admin,self.analyst):
            self.assertEqual(self.send([],headers=headers).status_code,403)
        self.assertEqual(self.send([],scheme='http').status_code,403)
        e=self.event()
        for bad in [dict(ip='127.0.0.1'),dict(id='a'),dict(kind=[]),dict(ts=True),dict(ts=self.now+999),
                    dict(account='raw'),dict(password='x'),dict(http_status=200),dict(simulated=True)]:
            self.assertEqual(self.send([e,e|bad]).status_code,400)
        self.assertEqual(self.send([e]*17).status_code,400)
        self.assertEqual(self.send([e],'nginx').status_code,400)
        self.assertFalse(self.get('dashboard')['events'])
        with patch('sentinelx.auth.accounts.time.monotonic',return_value=10**9):
            for _ in range(60):
                self.assertEqual(self.send([]).status_code,200)
            self.assertEqual(self.send([]).status_code,429)

    def test_rules(self):
        spec=rule()
        self.assertEqual(self.save(spec).status_code,200)
        self.assertEqual(self.save(spec).status_code,409)
        self.send([self.event(0),self.event(1,'other'),self.event(61)])
        self.assertFalse(self.get('dashboard')['alerts'])
        self.send([self.event(62)])
        result=next(a for a in self.get('dashboard')['alerts'] if a['rule'].startswith('Custom'))
        self.assertEqual((result['risk'],result['technique'],result['severity']),(87,'T1110','High'))
        self.assertIn('2 per account',result['reason'])
        for sim,expected in [(0,1),(1,0)]:
            preview=self.client.post('/api/builder/preview?simulated='+str(sim),headers=self.analyst,json=spec)
            self.assertEqual(preview.json['matches'],expected)
            self.assertEqual(len(preview.json['evidence']),expected*2)
        self.assertEqual(self.save(spec|dict(enabled=False),1).status_code,200)
        self.send([self.event(63)])
        self.assertEqual(self.get('incidents/'+str(result['id']))['hits'],1)
        self.assertEqual(len(self.get('builder?name=SSH%20failures')['history']),2)
        self.assertTrue(any('v2' in a['action'] for a in self.get('activity')['entries']))

    def test_authorization_and_data_only(self):
        for role in (self.collector,self.viewer,self.analyst):
            self.assertEqual(self.save(rule(),headers=role).status_code,403)
        for role in (self.viewer,self.collector):
            self.assertEqual(self.client.post('/api/builder/preview?simulated=1',headers=role,json=rule()).status_code,403)
            self.assertEqual(self.run_lab('Brute force',role).status_code,403)
        for bad in [dict(risk=True),dict(threshold=100),dict(technique='T9999'),dict(key='id;'),
                    dict(seconds=-1),dict(groups=None),dict(name='<script>'),dict(enabled=1)]:
            self.assertEqual(self.save(rule()|bad).status_code,400)
        for key in ('field','op','value'):
            spec=rule()
            spec['groups']['items'][0]['items'][0][key]="1' OR 1=1"
            self.assertEqual(self.save(spec).status_code,400)
        self.assertEqual(self.run_lab('Brute force',sim=0).status_code,400)

    def test_scenarios(self):
        self.send([self.event()])
        with patch('sentinelx.detection.engine.enqueue') as outbound:
            scenarios=self.get('lab',1)['scenarios']
            self.assertEqual(len(scenarios),7)
            for scenario in scenarios:
                run=self.run_lab(scenario['name']).json['run']
                dashboard=self.get('dashboard?run='+run,1)
                self.assertEqual(len(dashboard['events']),scenario['count'])
                self.assertTrue(all(e['run']==run and e['simulated'] for e in dashboard['events']))
                ids={a for e in dashboard['events'] for a in e['alerts']}
                hit=next(a for a in dashboard['alerts'] if a['id'] in ids and a['rule']==scenario['expected'])
                self.assertEqual(hit['technique'],scenario['technique'])
                item=self.get('incidents/'+str(hit['id']),1)
                self.assertTrue(all(e['run']==run for e in item['evidence']))
                self.assertEqual(self.client.post('/api/copilot?simulated=1',headers=self.analyst,
                    json=dict(alert=hit['id'],ai=False)).status_code,200)
            outbound.assert_not_called()
        self.assertEqual(self.get('dashboard')['total'],1)
        self.assertEqual(self.reset(run,self.analyst).status_code,403)
        self.assertEqual(self.reset(run).json['removed'],5)
        self.assertEqual(self.reset(run).status_code,404)
        self.assertEqual(len(self.get('lab',1)['runs']),6)
        self.assertEqual(self.get('dashboard')['total'],1)
        self.run_lab('Port scanning indicators')
        self.assertEqual(self.client.get('/api/incidents/'+str(hit['id']),headers=self.viewer).status_code,404)

    def test_recovery(self):
        def snapshot():
            return self.client.post('/api/recovery/backup',headers=self.operator).data
        self.save(rule())
        self.send([self.event()])
        run=self.run_lab('Brute force').json['run']
        original=snapshot()
        self.reset(run)
        self.send([self.event(1)])
        current=snapshot()
        result=self.client.post('/api/recovery/restore',headers=self.operator|{'X-Snapshot-Guard':current[:32].hex()},
                                content_type='application/octet-stream',data=original)
        self.assertEqual(result.status_code,200)
        create_app()
        self.assertEqual(self.get('builder')['rules'][0]['rule'],rule())
        self.assertEqual(self.get('lab',1)['runs'][0]['run'],run)
        self.assertEqual(self.send([self.event()]).json['duplicates'],1)
        self.assertEqual(self.get('health')['feeds'][0]['accepted'],1)

    def test_http_operator_boundaries_and_preview(self):
        spec = rule() | dict(key='hostname', threshold=2, seconds=60)
        spec['groups'] = dict(mode='OR',items=[
            dict(mode='AND',items=[dict(field='http_status',op='>=',value=400),
                                   dict(field='http_status',op='<=',value=403)]),
            dict(mode='AND',items=[dict(field='kind',op='is',value='web_probe')])])
        self.assertEqual(self.save(spec).status_code,200)
        rows = [self.event(i) | dict(kind='web',http_status=status,account=None)
                for i,status in [(0,400),(10,404),(60,403)]]
        self.assertEqual(self.send(rows,'nginx').json['accepted'],3)
        case=self.get('dashboard')['alerts'][0]
        item=self.get('incidents/'+str(case['id']))
        self.assertEqual([e['http_status'] for e in item['evidence']],[400,403])
        self.assertTrue(item['related'][0]['same_host'])
        self.assertEqual(item['related'][0]['source'],'nginx')
        preview=self.client.post('/api/builder/preview?simulated=0',headers=self.analyst,json=spec)
        self.assertEqual(item['evidence'],preview.json['evidence'])
        self.assertEqual(self.get('dashboard')['alerts'][0]['hits'],1)

    def test_isolated_runs_and_linked_reset(self):
        runs=[self.run_lab('Brute force').json['run'] for _ in range(2)]
        groups=[self.get('dashboard?run='+r,1)['events'] for r in runs]
        cases=[group[0]['alerts'][0] for group in groups]
        self.assertNotEqual(cases[0],cases[1])
        self.assertNotEqual(groups[0][0]['ip'],groups[1][0]['ip'])
        self.assertEqual(self.client.get('/api/dashboard?simulated=0&run='+runs[0],
                                         headers=self.viewer).status_code,400)
        for e in self.get('incidents/'+str(cases[0]),1)['related']:
            self.assertEqual(e['run'],runs[0])
        path='/api/incidents/'+str(cases[0])
        update=dict(status='Investigating',owner='alex',note='Synthetic')
        self.assertEqual(self.client.patch(path,headers=self.analyst,json=update|dict(links=cases[1:])).status_code,200)
        self.assertEqual(self.reset(runs[0]).status_code,409)
        self.assertEqual(self.client.patch(path,headers=self.analyst,json=update|dict(links=[])).status_code,200)
        self.assertEqual(self.reset(runs[0]).status_code,200)
        self.assertEqual(self.get('dashboard',1)['total'],5)
        self.assertEqual(self.get('lab',1)['runs'][0]['run'],runs[1])

    def test_restored_lab_does_not_reuse_retired_ids(self):
        run=self.run_lab('Brute force').json['run']
        old=self.get('dashboard',1)
        self.assertEqual(self.reset(run).status_code,200)
        image=self.client.post('/api/recovery/backup',headers=self.operator).data
        result=self.client.post('/api/recovery/restore',headers=self.operator|{'X-Snapshot-Guard':image[:32].hex()},
                                content_type='application/octet-stream',data=image)
        self.assertEqual(result.status_code,200)
        self.run_lab('Brute force')
        new=self.get('dashboard',1)
        for table in ('events','alerts'):
            self.assertGreater(min(e['id'] for e in new[table]),max(e['id'] for e in old[table]))

    def test_parser_rejects_raw_secrets_and_missing_fields(self):
        for source,line in [('linux','bad line'),('syslog','not a timestamp'),('nginx','access'),
                            ('apache','no status'),('json','{"password":"private"}'),
                            ('json','[]'),('json','{"kind":"failure","ts":1,"ip":"192.0.2.1"}')]:
            with self.assertRaises((ValueError,KeyError)):
                mask(source,line,2025,self.key,0)

    def test_batch_notification_wakeup_and_privacy(self):
        import threading
        workers = []
        def track(**options):
            thread = threading.Thread(**options)
            workers.append(thread)
            return thread

        def finish():
            # Keep the isolated schema and the webhook mock alive until the queue drains.
            for worker in workers:
                worker.join(5)
                self.assertFalse(worker.is_alive())

        threads = self.enterContext(patch('sentinelx.integrations.dispatch.threading',wraps=threading))
        threads.Thread.side_effect = track
        with patch.dict(os.environ, SX_WEBHOOK_URL='https://example.invalid'), \
                patch('sentinelx.integrations.dispatch.webhook') as webhook:
            self.client = create_app().test_client()
            self.analyst = self.login('alex')
            self.viewer = self.login('guest')
            self.assertEqual(self.run_lab('Brute force').status_code,201)
            self.assertFalse(webhook.called)
            rows = [self.event(i) for i in range(5)]
            self.assertEqual(self.send(rows).json['accepted'],5)
            finish()
            self.assertEqual(self.get('health')['deliveries'],[dict(channel='Webhook',state='Sent',total=1)])
            self.assertEqual(self.send(rows).json['duplicates'],5)
            finish()
            webhook.assert_called_once()
            message = webhook.call_args.args[0]
            self.assertIn('Live high-severity incident',message)
            for private in ('lab-1',rows[0]['ip'],rows[0]['account'],'protected'):
                self.assertNotIn(private,message)

    def test_replay_conflict_and_stream_guard(self):
        row = self.event()
        self.assertEqual(self.send([row]).status_code,200)
        self.assertEqual(self.send([self.event(2),row | {'kind':'success'}]).status_code,409)
        body = dict(source='json',sensor='lab-1',events=[self.event(3)],rejected=0)
        response = self.client.post('/api/ingest?simulated=1',base_url='https://localhost',
                                    headers=self.collector,json=body)
        self.assertEqual(response.status_code,400)
        self.assertEqual(self.get('dashboard')['total'],1)
        self.assertEqual(self.get('dashboard',1)['total'],0)

    def test_same_classic_line_in_different_years(self):
        line='Jan  1 00:00:00 host daemon: event'
        rows=[mask('syslog',line,year,self.key,0) for year in (2023,2024)]
        self.assertEqual(self.send(rows,'syslog').json['accepted'],2)
        self.assertEqual(self.send(rows,'syslog').json['duplicates'],2)

    def test_upgrade_preserves_phase7_cases(self):
        # setUp isolates SQLite paths and selects only disposable local PG schemas.
        import sqlite3
        for i in range(3):
            self.client.post('/api/events', headers=self.admin,
                json=dict(kind='failure',ip='192.0.2.5',account='training',simulated=True))
        before = self.get('dashboard',1)
        self.assertEqual(len(before['alerts']),1)
        if os.getenv('SX_POSTGRES_URL'):
            from sentinelx.database.postgres import Database
            db = Database(os.environ['SX_POSTGRES_URL'])
        else:
            db = sqlite3.connect(os.environ['SX_DB'])
        try:
            with db:
                db.execute('DROP INDEX stream_time')
                for table in ('origins','revisions','feeds','lab_runs'):
                    db.execute('DROP TABLE '+table)
        finally:
            db.close()
        create_app()
        create_app()
        after = self.get('dashboard',1)
        self.assertEqual(after['events'],before['events'])
        self.assertEqual(after['alerts'],before['alerts'])
        self.assertEqual(self.send([self.event()]).json['accepted'],1)
        self.assertEqual(self.save(rule()).status_code,200)
        self.assertEqual(self.run_lab('Unusual login').status_code,201)

    def test_limits_and_masking(self):
        address = '192.0.2.44'
        def masked(ip):
            return mask('json',json.dumps(dict(ts=self.now,kind='system',ip=ip)),None,self.key,0)
        self.assertEqual(masked(address)['ip'],masked('::ffff:'+address)['ip'])
        self.assertNotIn(address,str(masked(address)))
        for index in range(20):
            self.assertEqual(self.save(rule()|dict(name='Local '+str(index))).status_code,200)
        self.assertEqual(self.save(rule()).status_code,409)
        self.assertEqual(self.save(rule()|dict(name='Local 0',enabled=False),1).status_code,200)
        self.assertEqual(self.send([self.event(i) for i in range(16)]).json['accepted'],16)
        self.assertEqual(self.send([self.event(i) for i in range(16)]).json['duplicates'],16)
        hits=[a for a in self.get('dashboard')['alerts'] if a['rule'].startswith('Custom')]
        self.assertEqual(len(hits),19)
        self.assertTrue(all(a['hits']==15 for a in hits))
