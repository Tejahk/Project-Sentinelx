"""Detection quality uses only deterministic, labelled fixtures."""
import csv
from io import StringIO
import time
import unittest
from unittest.mock import patch

from app import create_app
from sentinelx.detection import quality
from tests import test_operations
from tests import test_phase8


class Quality(unittest.TestCase):
    setUp = test_phase8.Phase8.setUp
    login = test_operations.Operations.login
    seed = test_operations.Operations.seed
    get = test_phase8.Phase8.get
    save = test_phase8.Phase8.save

    def evaluate(self, data=None, role=None):
        return self.client.post('/api/quality?simulated=1',headers=role or self.analyst,
                                json=data if data is not None else {'mode':'builtin'})

    def test_isolated_catalog_and_metrics(self):
        for sim in (False, True):
            self.seed(sim)
        def state():
            return [(d['total'], d['events'], d['alerts']) for d in
                    [self.get('dashboard',0), self.get('dashboard',1)]]
        before = state()
        with patch('sentinelx.detection.engine.enqueue') as delivery, patch('sentinelx.detection.engine.store_event') as incident:
            result = self.evaluate()
            delivery.assert_not_called()
            incident.assert_not_called()
        self.assertEqual(result.status_code,201)
        data = result.json
        self.assertEqual(state(),before)
        self.assertEqual(self.get('lab',1)['runs'],[])
        self.assertNotIn('192.0.2.1',result.get_data(as_text=True))
        self.assertEqual(len(data['rows']),28)
        m = data['metrics']
        self.assertEqual([m[k] for k in ('TP','FP','TN','FN')],[11,3,11,3])
        for key in ('precision','recall','f1'):
            self.assertAlmostEqual(m[key],11/14)
        self.assertAlmostEqual(m['fpr'],3/14)
        self.assertTrue(all(row['reason'] for row in data['rows']))
        self.assertEqual(sum(row['tested'] for row in data['coverage']),14)
        settings = dict(name='Brute force',threshold=6,seconds=300)
        self.assertEqual(self.client.patch('/api/catalog/rules?simulated=1',headers=self.admin,
                                           json=settings).status_code,200)
        self.assertEqual(self.evaluate().json['metrics']['TP'],10)
        self.assertEqual(self.get('quality/1',1),data)

    def test_compare_disabled_revision_and_coverage(self):
        rule = test_phase8.rule()
        rule.update(threshold=5,seconds=600,technique='T1110.001',
                    groups=dict(mode='AND',items=[dict(mode='AND',items=[
                        dict(field='kind',op='is',value='failure')])]))
        self.assertEqual(self.save(rule,sim=1).status_code,200)
        self.assertEqual(self.save(rule|dict(threshold=6,enabled=False),1,sim=1).status_code,200)
        previous = self.get('builder',1)
        spec = dict(mode='custom',name=rule['name'],version=2,baseline=1,scenario='Brute force')
        data = self.evaluate(spec).json
        self.assertEqual(data['baseline']['TP'],2)
        self.assertEqual(data['metrics']['FN'],2)
        self.assertEqual(data['metrics']['f1'],0)
        self.assertIsNone(data['metrics']['precision'])
        self.assertEqual(data['regressions'],2)
        matrix = {r['code']:r for r in data['coverage']}
        self.assertEqual(matrix['T1110.001']['mapped'],1)
        self.assertEqual(matrix['T1110.001']['tested'],0)
        self.assertEqual(matrix['T1110']['tested'],2)
        self.assertEqual(matrix['T1110']['mapped'],0)
        self.assertEqual(self.get('builder',1),previous)
        self.assertEqual(self.evaluate(spec|dict(version=1,baseline=None)).json['metrics']['f1'],1)
        for change in [dict(version=True),dict(baseline=2),dict(name='?'),dict(scenario='bad'),
                       dict(events=[]),dict(baseline=False)]:
            self.assertEqual(self.evaluate(spec|change).status_code,400)
        self.assertEqual(self.evaluate(spec|dict(version=3)).status_code,404)

    def test_permissions_exports_and_stream_guard(self):
        self.save(test_phase8.rule(),sim=0)
        self.assertEqual(self.get('quality',1)['versions'],{})
        self.assertEqual(self.evaluate(dict(mode='custom',name='SSH failures',version=1,
                                             baseline=None,scenario='Brute force')).status_code,404)
        self.assertEqual(self.client.post('/api/quality?simulated=1',json={}).status_code,401)
        for suffix in ('','?simulated=0'):
            self.assertEqual(self.client.post('/api/quality'+suffix,headers=self.admin,
                                              json={'mode':'builtin'}).status_code,400)
        self.assertEqual(self.evaluate(role=self.admin).status_code,201)
        url = '/api/quality/1/report?format='
        for role in (self.viewer,self.collector):
            self.assertEqual(self.evaluate(role=role).status_code,403)
            self.assertEqual(self.client.post(url+'pdf&simulated=1',headers=role).status_code,403)
        self.assertEqual(self.client.get('/api/quality?simulated=1',headers=self.collector).status_code,403)
        self.assertEqual(self.client.get('/api/quality/1?simulated=0',headers=self.viewer).status_code,400)
        self.assertEqual(self.client.post(url+'html&simulated=1',headers=self.admin).status_code,400)
        pdf = self.client.post(url+'pdf&simulated=1',headers=self.analyst)
        self.assertTrue(pdf.data.startswith(b'%PDF-'))
        self.assertEqual(pdf.headers['Cache-Control'],'no-store')
        export = self.client.post(url+'csv&simulated=1',headers=self.analyst)
        rows = list(csv.reader(StringIO(export.data.decode('utf-8-sig'))))
        self.assertEqual(rows[0][0],'SIMULATED')
        self.assertEqual(rows[3][1:5],['11','3','11','3'])
        self.assertEqual(rows[-1][2],'Benign')

    def test_history_limits_and_restore(self):
        self.evaluate()
        def backup():
            r=self.client.post('/api/recovery/backup',headers=self.operator)
            self.assertEqual(r.status_code,200)
            return r.data
        snapshot=backup()
        for _ in range(19):
            self.assertEqual(self.evaluate().status_code,201)
        self.assertEqual(self.evaluate().status_code,429)
        with patch('sentinelx.auth.accounts.time.monotonic',return_value=time.monotonic()+61):
            for _ in range(6):
                self.assertEqual(self.evaluate().status_code,201)
        self.assertEqual(len(self.get('quality',1)['history']),25)
        self.assertEqual(self.client.get('/api/quality/1?simulated=1',headers=self.viewer).status_code,404)
        restore = self.client.post('/api/recovery/restore',data=snapshot,
            headers=self.operator|{'X-Snapshot-Guard':backup()[:32].hex()},content_type='application/octet-stream')
        self.assertEqual(restore.status_code,200)
        self.client=create_app().test_client()
        self.viewer=self.login('guest')
        self.assertEqual(len(self.get('quality',1)['history']),1)
        self.assertEqual(self.get('quality/1',1)['metrics']['TP'],11)

    def test_undefined_scores(self):
        self.assertIsNone(quality.score([{'outcome':'TN'}])['f1'])
        self.assertIsNone(quality.score([{'outcome':'TP'}])['fpr'])
