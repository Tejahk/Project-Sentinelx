"""Outbound boundary: public rule definitions or manually supplied global IPs only."""
from collections import deque
import http.client
import ipaddress
import json
import os
import re
import threading
import time
from urllib.parse import quote

from flask import abort

from sentinelx.detection.engine import CATALOG


class Providers:
    def __init__(self):
        self.lock = threading.Lock()
        self.cache = {}
        self.last = {}
        self.calls = {name: deque() for name in ('VirusTotal', 'AbuseIPDB', 'OpenAI', 'Gemini')}

    def fetch(self, provider, key, cache_key, load):
        if not key:
            return {'status': 'Not configured'}
        now = time.monotonic()
        with self.lock:
            identity = (provider, cache_key)
            cached = self.cache.get(identity)
            if cached and cached[0] > now:
                return dict(cached[1], cached=True)
            calls = self.calls[provider]
            while calls and calls[0] <= now - 60:
                calls.popleft()
            if len(calls) >= 4:
                return {'status': 'Rate limited'}
            calls.append(now)
        try:
            result = dict(status='Available', result=load(), checked=int(time.time()))
            ttl = 900
        except GeminiFailure as failure:
            result = {'status': failure.args[0]}
            ttl = 30
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, IndexError,
                RecursionError, OverflowError) as exc:
            status = 'Provider unavailable'
            if provider == 'Gemini':
                if isinstance(exc, TimeoutError):
                    status = 'Request timed out'
                elif isinstance(exc, (OSError, http.client.HTTPException)):
                    status = 'Connection or HTTP protocol failure'
                else:
                    status = 'Invalid response or guidance JSON'
            result = {'status': status}
            ttl = 30
        except Quota:
            result = {'status': 'HTTP 429 · Rate or quota limit' if provider == 'Gemini' else 'Provider quota reached'}
            ttl = 60
        with self.lock:
            if len(self.cache) >= 256:
                self.cache.pop(next(iter(self.cache)))
            self.last[provider] = result['status']
            self.cache[identity] = (now + ttl, result)
        return dict(result, cached=False)

    def lookup(self, raw):
        if not isinstance(raw, str) or '%' in raw:
            abort(400)
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            abort(400)
        if (not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_private
                or getattr(addr, 'ipv4_mapped', None) or getattr(addr, 'sixtofour', None)):
            abort(400)
        ip = quote(str(addr), safe='')
        vt = os.getenv('SX_VT_KEY')
        abuse = os.getenv('SX_ABUSEIPDB_KEY')

        def virus_total():
            obj = exchange('www.virustotal.com', '/api/v3/ip_addresses/' + ip, {'x-apikey': vt})
            stats = obj['data']['attributes']['last_analysis_stats']
            return {'Malicious engines': count(stats['malicious']),
                    'Suspicious engines': count(stats['suspicious'])}

        def abuse_ip():
            obj = exchange('api.abuseipdb.com', '/api/v2/check?maxAgeInDays=90&ipAddress=' + ip,
                           {'Key': abuse, 'Accept': 'application/json'})['data']
            return {'Abuse confidence (%)': count(obj['abuseConfidenceScore'], 100),
                    'Reports (90 days)': count(obj['totalReports'])}

        return {'VirusTotal': self.fetch('VirusTotal', vt, ip, virus_total),
                'AbuseIPDB': self.fetch('AbuseIPDB', abuse, ip, abuse_ip)}

    def advice(self, rule_name, multiple):
        # No free-form input, identifiers, counts, timestamps or notes cross this boundary.
        definition = next((r.description for r in CATALOG if r.name == rule_name),
                          'Custom security event correlation' if rule_name.startswith('Custom · ') else 'Match against a local indicator')
        gemini = os.getenv('SX_GEMINI_KEY')
        provider = 'Gemini' if gemini else 'OpenAI'
        key = gemini or os.getenv('SX_OPENAI_KEY')
        model = 'gpt-4o-mini'
        if gemini:
            model = os.getenv('SX_GEMINI_MODEL', '').strip().removeprefix('models/')
            if not re.fullmatch(r'gemini-[a-z0-9][a-z0-9.-]{0,95}', model):
                return {'provider': provider, 'status': 'Check SX_GEMINI_MODEL'}

        def generate():
            prompt = (
                'Return a JSON object with two strings, single and multiple. Analyze this '
                'detection for one observed source and for multiple distinct sources. '
                'Each string should explain risk, a benign explanation, verification and '
                'proportionate mitigation in 75 words. Sources may be masked or unknown. '
                'No commands, links, or claims of compromise. Detection: ' + definition)
            if gemini:
                text = gemini_text(model, key, prompt)
            else:
                request = {'model': model, 'store': False, 'max_tokens': 500,
                           'response_format': {'type': 'json_object'},
                           'messages': [{'role': 'user', 'content': prompt}]}
                obj = exchange('api.openai.com', '/v1/chat/completions',
                               {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'}, request)
                text = obj['choices'][0]['message']['content']
            if not isinstance(text, str) or not text.strip() or key in text:
                raise ValueError
            variants = json.loads(text)
            if not isinstance(variants, dict):
                raise ValueError
            for name in ('single', 'multiple'):
                value = variants[name]
                if not isinstance(value, str) or not value.strip() or len(value) > 1400 or key in value:
                    raise ValueError
            return variants

        # Select the evidence-matched interpretation locally, even on a cache hit.
        reply = self.fetch(provider, key, (model, definition), generate)
        reply['provider'] = provider
        if 'result' in reply:
            reply['result'] = reply['result']['multiple' if multiple else 'single']
        return reply


def gemini_text(model, key, prompt):
    body = {'contents': [{'parts': [{'text': prompt}]}],
            'generationConfig': {'responseMimeType': 'application/json', 'maxOutputTokens': 2048}}
    result = exchange('generativelanguage.googleapis.com', f'/v1beta/models/{model}:generateContent',
                      {'x-goog-api-key': key, 'Content-Type': 'application/json'}, body)
    feedback = result.get('promptFeedback') if isinstance(result, dict) else None
    if isinstance(feedback, dict) and feedback.get('blockReason'):
        raise GeminiFailure('Prompt blocked')
    if not isinstance(result, dict) or not result.get('candidates'):
        raise GeminiFailure('No response candidates')
    candidate = result['candidates'][0]
    reason = candidate.get('finishReason') if isinstance(candidate, dict) else None
    if reason == 'MAX_TOKENS':
        raise GeminiFailure('Output token limit reached')
    if reason != 'STOP':
        raise GeminiFailure('Generation blocked or incomplete')
    parts = candidate['content']['parts']
    return ''.join(part['text'] for part in parts if isinstance(part, dict) and not part.get('thought'))


class GeminiFailure(Exception):
    """Only locally defined messages may reach the dashboard and audit trail."""


def gemini_http_status(response):
    # Google can return HTTP 400 for both invalid keys and unsupported inputs.
    code = response.status
    label = {400: 'Request rejected', 401: 'Authentication failed',
             403: 'Access denied', 404: 'Model or method unavailable',
             503: 'Service unavailable'}.get(code, 'Request failed')
    if code in (400, 403):
        try:
            details = json.loads(response.read(32768))['error']['details']
            for item in details:
                if isinstance(item, dict) and item.get('reason') in (
                        'API_KEY_INVALID', 'API_KEY_EXPIRED', 'API_KEY_SERVICE_BLOCKED',
                        'API_KEY_IP_ADDRESS_BLOCKED', 'SERVICE_DISABLED', 'BILLING_DISABLED'):
                    label = item['reason']
                    break
        except (ValueError, KeyError, TypeError, RecursionError, OSError, http.client.HTTPException):
            pass
    return f'HTTP {code} · {label}'


class Quota(Exception):
    pass


def count(n, maximum=2**63-1):
    if type(n) is not int or not 0 <= n <= maximum:
        raise ValueError
    return n


def exchange(host, path, headers, body=None):
    # Fixed TLS origins. Never follow redirects or surface provider error bodies.
    conn = http.client.HTTPSConnection(host, timeout=6)
    try:
        conn.request('POST' if body else 'GET', path,
                     json.dumps(body).encode() if body else None, headers)
        response = conn.getresponse()
        if response.status == 429:
            raise Quota
        if response.status != 200:
            if host == 'generativelanguage.googleapis.com':
                raise GeminiFailure(gemini_http_status(response))
            raise ValueError
        raw = response.read(524289)
        if len(raw) > 524288:
            raise ValueError
        return json.loads(raw)
    finally:
        conn.close()
