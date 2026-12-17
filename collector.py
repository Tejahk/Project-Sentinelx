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


# Only selected fields leave PowerShell. Never request rendered messages or script text.
READ = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Read-Channel($channel, [long]$last, $ids) {
$top = (Get-WinEvent -LogName $channel -MaxEvents 1).RecordId
$gap = $false
if ($last -ge 0) {
    $oldest = (Get-WinEvent -LogName $channel -Oldest -MaxEvents 1).RecordId
    if ($last -gt $top -or $last -lt ($oldest - 1)) {
        $last = $oldest - 1
        $gap = $true
    }
}
$filter = "*[System[($ids) and EventRecordID <= $top"
if ($last -ge 0) { $filter += " and EventRecordID > $last" }
$filter += "]]"
$params = @{LogName=$channel; FilterXPath=$filter; MaxEvents=16; Oldest=$true}
if ($last -lt 0) { $params.MaxEvents=1; $params.Oldest=$false }
try { $items = @(Get-WinEvent @params) }
catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    $items = @()
}
$rows = @(foreach ($item in $items) {
    if ($item.Id -eq 4104) {
        if ($item.ProcessId -eq $PID) { continue }
        # Metadata only. Do not render this event or read its Properties.
        @{
            record_id=$item.RecordId
            event_id=4104
            occurred=$item.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", [cultureinfo]::InvariantCulture)
            logon_type=0
            account=[string]$item.UserId
            ip='-'
        }
        continue
    }
    $fields = @{}
    foreach ($field in ([xml]$item.ToXml()).Event.EventData.Data) {
        $fields[$field.Name] = $field.InnerText
    }
    $account = $fields.TargetDomainName + '\' + $fields.TargetUserName
    $category = $null
    if ($item.Id -eq 4688) {
        $account = $fields.SubjectDomainName + '\' + $fields.SubjectUserName
        $category = 'process'
        if ([IO.Path]::GetFileName($fields.NewProcessName) -in @('powershell.exe','pwsh.exe','powershell_ise.exe')) {
            # Skip PowerShell readers started by this collector.
            if ($fields.ProcessId -and [long]$fields.ProcessId -eq [long]$env:SX_READER_PARENT) { continue }
            $category = 'powershell'
        }
    }
    $row = @{
        record_id=$item.RecordId
        event_id=$item.Id
        occurred=$item.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", [cultureinfo]::InvariantCulture)
        logon_type=[int]$fields.LogonType
        account=$account
        ip=$fields.IpAddress
    }
    if ($category) { $row.process_class = $category }
    $row
})
if ($items.Count -eq 16) { $top=$items[-1].RecordId }
@{cursor=$top; rows=$rows; gap=$gap}
}
$ids = 'EventID=4624 or EventID=4625'
if ($env:SX_EXTENDED -eq '1') { $ids += ' or EventID=4648 or EventID=4688' }
$page = Read-Channel 'Security' $env:SX_CURSOR $ids
if ($env:SX_SCRIPT_CURSOR) {
    try {
        $page.scripts = Read-Channel 'Microsoft-Windows-PowerShell/Operational' $env:SX_SCRIPT_CURSOR 'EventID=4104'
    } catch { $page.scripts = $null }
}
$page | ConvertTo-Json -Depth 5 -Compress
"""


def read_security(cursor, extended=False, script_cursor=None):
    shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    result = subprocess.run([str(shell), '-NoProfile', '-NonInteractive', '-Command', READ],
                            capture_output=True, check=True, timeout=45,
                            env={**os.environ, 'SX_CURSOR': str(cursor),
                                 'SX_SCRIPT_CURSOR': '' if script_cursor is None else str(script_cursor),
                                 'SX_EXTENDED': str(int(extended)), 'SX_READER_PARENT': str(os.getpid())})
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
    clean = {k: row[k] for k in ('event_id', 'record_id', 'occurred', 'logon_type')}
    if row['event_id'] == 4688:
        if row.get('process_class') not in ('powershell', 'process'):
            raise ValueError
        clean['process_class'] = row['process_class']
    clean['account'] = 'u-' + tag('user:' + row['account'].casefold())[:32]
    clean['ip'] = 'fd00' + ''.join(':' + masked[i:i+4] for i in range(0, 28, 4))
    return clean


def post(origin, route, token, data):
    # HTTPSConnection uses certificate and hostname verification and never follows redirects.
    conn = http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=20)
    try:
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        conn.request('POST', '/api/' + route, json.dumps(data).encode(), headers)
        response = conn.getresponse()
        if response.status == 429 or response.status >= 500:
            raise OSError
        if route == 'telemetry' and response.status == 401:
            raise SystemExit('HTTP 401: device authentication failed. Check the original device '
                             'secret and Live registration. An operator token cannot send telemetry.')
        if route == 'collectors' and response.status == 409:
            raise SystemExit('HTTP 409: hostname or secret already enrolled. Check Live registration.')
        if route == 'collectors/rotate' and response.status == 403:
            raise SystemExit('HTTP 403: rotation requires a named admin.')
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


def collect(origin, host, token, extended=False, scripts=False):
    root = Path(os.environ['LOCALAPPDATA']) / 'SentinelX'
    root.mkdir(exist_ok=True)
    name = hashlib.sha256((origin.netloc + '/' + host).encode()).hexdigest()
    checkpoint = root / (name + '.cursor')
    script_path = root / (name + '-ps.cursor')

    def position(path):
        return int(path.read_text('ascii')) if path.exists() else -1
    build = int(platform.win32_ver()[1].split('.')[2])
    key = token.encode()
    delay = 2
    while True:
        try:
            page = read_security(position(checkpoint), extended, position(script_path) if scripts else None)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            page = None
        pages = [(checkpoint, page)]
        if scripts and page:
            pages.append((script_path, page.get('scripts')))
        backlog = False
        for path, part in pages:
            try:
                if not part:
                    raise ValueError
                events = [redact(row, key) for row in part['rows']]
                next_cursor = part['cursor']
                health = 'gap' if part['gap'] else 'ok'
            except (ValueError, KeyError, TypeError):
                events, next_cursor, health = [], None, 'read_error'
                print('Event log read failed. Check channel and access.', flush=True)
            batch = dict(hostname=host, events=events, health=health, build=build)
            while True:
                try:
                    deliver(lambda body: post(origin, 'telemetry', token, body),
                            batch, path, next_cursor)
                    break
                except (OSError, http.client.HTTPException, ValueError):
                    print(f'Delivery or checkpoint failed. Retrying in {delay}s.', flush=True)
                    time.sleep(delay)
                    delay = min(delay * 2, 60)
            delay = 2
            backlog |= len(events) == 16
            print(f'{health} · {len(events)} events acknowledged', flush=True)
        time.sleep(1 if backlog else 15)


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
    parser.add_argument('--extended', action='store_true', help='Include Security 4648 and 4688 process categories')
    parser.add_argument('--script-blocks', action='store_true', help='Include PowerShell 4104 metadata only')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--rotate', metavar='HOSTNAME', help='Replace a lost device secret as a named admin')
    mode.add_argument('--register', metavar='HOSTNAME')
    mode.add_argument('--hostname', metavar='HOSTNAME', help='Enrolled name if different from COMPUTERNAME')
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    if (origin.scheme != 'https' or not origin.hostname or origin.username is not None
            or origin.path not in ('', '/') or origin.query or origin.fragment):
        parser.error('Use an HTTPS origin only')
    if not sys.stdin.isatty():
        parser.error('Use a private interactive terminal')
    if not (args.register or args.rotate) and sys.platform != 'win32':
        parser.error('Collection requires Windows')
    host = (args.rotate or args.register or args.hostname or os.environ['COMPUTERNAME']).upper()
    if '' in (args.rotate, args.hostname, args.register) or not re.fullmatch('[A-Z0-9][A-Z0-9-]{0,62}', host):
        parser.error('Invalid enrolled hostname')
    token = hidden_input('Dedicated device secret (64 lowercase hex characters): ')
    # Remove only boundary artifacts from clipboard copies.
    boundary = ' \t\r\n\ufeff\u200b\xa0'
    token = token.strip(boundary)
    if not re.fullmatch('[a-f0-9]{64}', token):
        parser.error('Invalid device secret format')
    if args.rotate:
        if hidden_input('Confirm new device secret: ').strip(boundary) != token:
            parser.error('Secrets do not match')
        print(f'Replace the credential for {host} on {origin.netloc}. The old secret will stop working.')
        username = input('Named admin username: ').strip()
        session = post(origin, 'login', None, dict(username=username, password=hidden_input('Admin password: ')))
        try:
            post(origin, 'collectors/rotate', session['token'],
                 dict(hostname=host, digest=hashlib.sha256(token.encode()).hexdigest()))
            print('Credential rotated. Restart collection with the new device secret.')
        finally:
            try:
                post(origin, 'logout', session['token'], {})
            except (Exception, SystemExit):
                print('Logout unconfirmed. Revoke admin sessions in System health.', file=sys.stderr)
    elif args.register:
        analyst = hidden_input('Analyst token: ')
        post(origin, 'collectors', analyst, dict(hostname=host,
             digest=hashlib.sha256(token.encode()).hexdigest()))
        print('Registered')
    else:
        collect(origin, host, token, args.extended, args.script_blocks)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception:
        sys.exit('Collector stopped. Check endpoint, permissions and configuration.')
