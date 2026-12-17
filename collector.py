"""Run on an authorized Windows endpoint with Python 3.12. Standard library only."""
import argparse
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit


# Only selected Security fields leave PowerShell. Do not request rendered messages.
READ = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$last = [long]$env:SX_CURSOR
$top = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
$gap = $false
if ($last -ge 0) {
    $oldest = (Get-WinEvent -LogName Security -Oldest -MaxEvents 1).RecordId
    if ($last -gt $top -or $last -lt ($oldest - 1)) {
        $last = $oldest - 1
        $gap = $true
    }
}
$filter = "*[System[(EventID=4624 or EventID=4625) and EventRecordID <= $top"
if ($last -ge 0) { $filter += " and EventRecordID > $last" }
$filter += "]]"
$params = @{LogName='Security'; FilterXPath=$filter; MaxEvents=16; Oldest=$true}
if ($last -lt 0) { $params.MaxEvents=1; $params.Oldest=$false }
try { $items = @(Get-WinEvent @params) }
catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    $items = @()
}
$rows = @(foreach ($item in $items) {
    $fields = @{}
    foreach ($field in ([xml]$item.ToXml()).Event.EventData.Data) {
        $fields[$field.Name] = $field.InnerText
    }
    @{
        record_id=$item.RecordId
        event_id=$item.Id
        occurred=$item.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", [cultureinfo]::InvariantCulture)
        logon_type=[int]$fields.LogonType
        account=($fields.TargetDomainName + '\' + $fields.TargetUserName)
        ip=$fields.IpAddress
    }
})
if ($rows.Count -eq 16) { $top=$rows[-1].record_id }
@{cursor=$top; rows=$rows; gap=$gap} | ConvertTo-Json -Depth 4 -Compress
"""


def read_security(cursor):
    shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    result = subprocess.run([str(shell), '-NoProfile', '-NonInteractive', '-Command', READ],
                            capture_output=True, check=True, timeout=45,
                            env={**os.environ, 'SX_CURSOR': str(cursor)})
    return json.loads(result.stdout.decode('utf-8-sig'))


def redact(row, key):
    def tag(value):
        return hmac.new(key, value.encode(), 'sha256').hexdigest()

    try:
        addr = ipaddress.ip_address(row['ip'])
        source = str(getattr(addr, 'ipv4_mapped', None) or addr)
    except ValueError:
        source = 'local-or-unknown'
    masked = tag('ip:' + source)
    return {**row, 'account': 'u-' + tag('user:' + row['account'].casefold())[:32],
            'ip': 'fd00' + ''.join(':' + masked[i:i+4] for i in range(0, 28, 4))}


def post(origin, route, token, data):
    # HTTPSConnection uses certificate and hostname verification and never follows redirects.
    conn = http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=20)
    try:
        conn.request('POST', '/api/' + route, json.dumps(data).encode(),
                     {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status == 429 or response.status >= 500:
            raise OSError
        if route == 'telemetry' and response.status == 400:
            # Never display an arbitrary server response or rejected values.
            try:
                reason = json.loads(response.read(4096)).get('field')
            except (ValueError, AttributeError, RecursionError):
                reason = None
            if reason in ('events', 'health', 'build', 'event_id', 'record_id',
                          'logon_type', 'account', 'ip', 'occurred', 'batch'):
                raise SystemExit(f'HTTP 400: invalid telemetry field {reason}.')
            if reason == 'hostname':
                raise SystemExit('HTTP 400: hostname mismatch. Use --hostname with the registered name.')
            raise SystemExit('HTTP 400: telemetry rejected. Check --hostname and the Windows clock.')
        if response.status not in (200, 201):
            raise SystemExit(f'Server returned HTTP {response.status}. Check enrollment and configuration.')
        return json.loads(response.read(4096))
    finally:
        conn.close()


def deliver(send, batch, checkpoint, cursor):
    response = send(batch)
    if response.get('accepted', -1) + response.get('duplicates', -1) != len(batch['events']):
        raise OSError
    if cursor is not None:
        temp = checkpoint.with_suffix('.tmp')
        temp.write_text(str(cursor), encoding='ascii')
        temp.replace(checkpoint)


def collect(origin, host, token):
    root = Path(os.environ['LOCALAPPDATA']) / 'SentinelX'
    root.mkdir(exist_ok=True)
    name = hashlib.sha256((origin.netloc + '/' + host).encode()).hexdigest()
    checkpoint = root / (name + '.cursor')
    cursor = int(checkpoint.read_text('ascii')) if checkpoint.exists() else -1
    build = int(platform.win32_ver()[1].split('.')[2])
    key = token.encode()
    delay = 2
    while True:
        try:
            page = read_security(cursor)
            events = [redact(row, key) for row in page['rows']]
            next_cursor = page['cursor']
            health = 'gap' if page['gap'] else 'ok'
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            events, next_cursor, health = [], None, 'read_error'
            print('Security log read failed. Check Event Log Readers access.', flush=True)
        batch = dict(hostname=host, events=events, health=health, build=build)
        while True:
            try:
                deliver(lambda body: post(origin, 'telemetry', token, body),
                        batch, checkpoint, next_cursor)
                break
            except (OSError, http.client.HTTPException, ValueError):
                print(f'Delivery or checkpoint failed. Retrying in {delay}s.', flush=True)
                time.sleep(delay)
                delay = min(delay * 2, 60)
        if next_cursor is not None:
            cursor = next_cursor
        delay = 2
        print(f'{health} · {len(events)} events acknowledged', flush=True)
        time.sleep(1 if len(events) == 16 else 15)


def hidden_input(prompt):
    if sys.platform != 'win32':
        return getpass.getpass(prompt)
    # Let the Windows console handle line editing and paste instead of getwch().
    import ctypes
    import msvcrt
    from ctypes import wintypes

    console = ctypes.WinDLL('kernel32', use_last_error=True)
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(sys.stdin.fileno()))
    mode = wintypes.DWORD()
    if not console.GetConsoleMode(handle, ctypes.byref(mode)):
        raise SystemExit('Use an interactive Windows console.')
    line_input, echo_input = 0x02, 0x04
    try:
        if not console.SetConsoleMode(handle, (mode.value | line_input) & ~echo_input):
            raise SystemExit('Cannot disable console echo.')
        print(prompt, end='', file=sys.stderr, flush=True)
        return sys.stdin.readline().rstrip('\r\n')
    finally:
        if not console.SetConsoleMode(handle, mode.value):
            raise SystemExit('Cannot restore console mode. Close this terminal.')
        print(file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('origin')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--register', metavar='HOSTNAME')
    mode.add_argument('--hostname', metavar='HOSTNAME', help='Enrolled name if different from COMPUTERNAME')
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    if (origin.scheme != 'https' or not origin.hostname or origin.username is not None
            or origin.path not in ('', '/') or origin.query or origin.fragment):
        parser.error('Use an HTTPS origin only')
    if not sys.stdin.isatty():
        parser.error('Use a private interactive terminal')
    if not args.register and sys.platform != 'win32':
        parser.error('Collection requires Windows')
    host = (args.register or args.hostname or os.environ['COMPUTERNAME']).upper()
    if args.hostname == '' or args.register == '' or not re.fullmatch('[A-Z0-9][A-Z0-9-]{0,62}', host):
        parser.error('Invalid enrolled hostname')
    token = hidden_input('Dedicated device secret (64 lowercase hex characters): ')
    # Remove only boundary artifacts from clipboard copies.
    token = token.strip(' \t\r\n\ufeff\u200b\xa0')
    if not re.fullmatch('[a-f0-9]{64}', token):
        parser.error('Invalid device secret format')
    if args.register:
        analyst = hidden_input('Analyst token: ')
        post(origin, 'collectors', analyst, dict(hostname=host,
             digest=hashlib.sha256(token.encode()).hexdigest()))
        print('Registered')
    else:
        collect(origin, host, token)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit('Collector stopped. Check endpoint, permissions and configuration.')
