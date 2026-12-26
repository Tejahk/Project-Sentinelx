"""One-shot importer for authorized, stable log files. Standard library only."""
import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

if __package__:
    from .collector import post
else:
    # A standalone deployment only needs these two adjacent scripts.
    from collector import post

ACCESS = re.compile(r'(\S+) \S+ \S+ \[([^\]]+)\] "[A-Z]+ (\S+) HTTP/[0-9.]+" (\d{3}) .*')
SYSLOG = re.compile(r'(?:<\d{1,3}>)?(?:(\w{3} +\d+ \d\d:\d\d:\d\d|\S+)) (\S+) (.+)')
LOGIN = re.compile(r'sshd(?:-session)?(?:\[\d+\])?: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) ')
TYPES = ('system','failure','success','privilege','web','web_probe')


def parse(source, line, year):
    account = status = None
    if source == 'json':
        data = json.loads(line)
        if not isinstance(data,dict) or set(data)-{'ts','kind','ip','account','http_status'}:
            raise ValueError
        ts, kind, address = data['ts'], data['kind'], data['ip']
        account, status = data.get('account'), data.get('http_status')
        if kind not in TYPES or not isinstance(address,str):
            raise ValueError
        ipaddress.ip_address(address)
    elif source in ('apache','nginx'):
        match = ACCESS.fullmatch(line)
        if not match:
            raise ValueError
        address, stamp, target, code = match.groups()
        ipaddress.ip_address(address)
        ts = int(datetime.strptime(stamp,'%d/%b/%Y:%H:%M:%S %z').timestamp())
        status = int(code)
        path = unquote(target.split('?')[0]).lower()
        kind = 'web_probe' if any(p in path.split('/') for p in ('..','.env','.git')) else 'web'
    else:
        match = SYSLOG.fullmatch(line)
        if not match:
            raise ValueError
        stamp, host, message = match.groups()
        if ' ' in stamp:
            if not year:
                raise ValueError
            date = datetime.strptime(f'{year} {stamp}', '%Y %b %d %H:%M:%S').replace(tzinfo=timezone.utc)
        else:
            date = datetime.fromisoformat(stamp)
            if date.tzinfo is None:
                raise ValueError
        ts = int(date.timestamp())
        address = 'host:'+host
        login = LOGIN.match(message)
        if source == 'linux' and login:
            outcome, account, address = login.groups()
            ipaddress.ip_address(address)
            kind = 'failure' if outcome=='Failed' else 'success'
        elif re.match(r'sudo(?:\[\d+\])?:.*(?:authentication failure|NOT in sudoers|not in sudoers)', message):
            kind = 'privilege'
        elif source == 'syslog':
            kind = 'system'
        else:
            raise ValueError
    if type(ts) is not int or not 0<ts<=time.time()+60:
        raise ValueError
    if account is not None or kind in ('success','failure'):
        if not isinstance(account,str) or not 1<=len(account)<=128:
            raise ValueError
    if kind in ('web','web_probe'):
        if type(status) is not int or not 100<=status<=599:
            raise ValueError
    elif status is not None:
        raise ValueError
    return ts, kind, address, account, status


def mask(source, line, year, key, offset):
    ts, kind, address, account, status = parse(source,line,year)

    def digest(text):
        return hmac.new(key,text.encode(),'sha256').hexdigest()

    if not address.startswith('host:'):
        addr = ipaddress.ip_address(address)
        address = str(getattr(addr,'ipv4_mapped',None) or addr)
    ident = digest('ip:'+address)
    # Preserve existing IDs for formats with an explicit year.
    identity = f'line:{offset}:{line}'
    if source in ('syslog','linux') and ' ' in SYSLOG.fullmatch(line).group(1):
        identity = f'{year}:{identity}'
    return dict(id=digest(identity), ts=ts, kind=kind, http_status=status,
                ip='fd00'+''.join(':'+ident[i:i+4] for i in range(0,28,4)),
                account='u-'+digest('user:'+account)[:32] if account else None)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('origin')
    cli.add_argument('source',choices=('linux','syslog','nginx','apache','json'))
    cli.add_argument('sensor')
    cli.add_argument('file')
    cli.add_argument('--year',type=int)
    args = cli.parse_args()
    origin = urlsplit(args.origin)
    if (origin.scheme!='https' or not origin.hostname or origin.username is not None
            or origin.path not in ('','/') or origin.query or origin.fragment):
        cli.error('Use an HTTPS origin only')
    token = os.environ.get('SX_COLLECTOR','')
    secret = os.environ.get('SX_MASK_KEY','')
    if len(token)<32 or len(secret)<32 or token==secret:
        cli.error('Set distinct SX_COLLECTOR and SX_MASK_KEY secrets')
    batch = dict(source=args.source,sensor=args.sensor,events=[],rejected=0)

    def flush():
        for delay in (0,2,5,60):
            time.sleep(delay)
            try:
                reply = post(origin,'ingest',token,batch)
                if reply['accepted']+reply['duplicates']!=len(batch['events']):
                    raise OSError
                break
            except OSError:
                if delay==60:
                    raise SystemExit('Delivery failed. Retry the same file.')
        print('Accepted %d · duplicates %d · skipped %d' %
              (reply['accepted'],reply['duplicates'],batch['rejected']))
        batch.update(events=[],rejected=0)

    with open(args.file,'rb') as log:
        while True:
            offset = log.tell()
            raw = log.readline(8193)
            if not raw:
                break
            try:
                if len(raw)>8192:
                    while raw and not raw.endswith(b'\n'):
                        raw=log.readline(8193)
                    raise ValueError
                row = mask(args.source,raw.decode().rstrip('\r\n'),args.year,secret.encode(),offset)
                batch['events'].append(row)
            except (ValueError,KeyError,TypeError,OverflowError,RecursionError):
                batch['rejected']+=1
            if len(batch['events'])==16 or batch['rejected']>=1000:
                flush()
        if batch['events'] or batch['rejected'] or not offset:
            flush()


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError,KeyError,TypeError):
        raise SystemExit('Check file, HTTPS origin and collector configuration.') from None
