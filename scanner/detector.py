import re
import requests
from .payloads import XSS_PAYLOADS, SQLI_PAYLOADS, SQL_ERRORS, CSRF_TOKEN_NAMES


def detect_xss(session, form, payload):
    data = {}
    for inp in form['inputs']:
        data[inp['name']] = payload if inp['type'] in ('text', 'search', 'email', 'url', 'textarea') else inp.get('value', '')
    try:
        if form['method'] == 'post':
            r = session.post(form['action'] or form['page'], data=data, timeout=10)
        else:
            r = session.get(form['action'] or form['page'], params=data, timeout=10)
    except Exception:
        return None
    if not r:
        return None
    if payload in r.text:
        return {'evidence': payload, 'response_snippet': r.text[:200]}
    return None


def detect_sqli(session, form, payload):
    data = {}
    for inp in form['inputs']:
        data[inp['name']] = payload if inp['type'] in ('text', 'search', 'email', 'url', 'textarea') else inp.get('value', '')
    try:
        if form['method'] == 'post':
            r = session.post(form['action'] or form['page'], data=data, timeout=10)
        else:
            r = session.get(form['action'] or form['page'], params=data, timeout=10)
    except Exception:
        return None
    if not r:
        return None
    text = r.text.lower()
    for pattern in SQL_ERRORS:
        if re.search(pattern, text):
            return {'evidence': pattern, 'response_snippet': r.text[:200]}
    return None


def detect_csrf(form):
    # If a form does not include a CSRF token input, it's suspicious
    names = [inp['name'].lower() for inp in form['inputs']]
    for token_name in CSRF_TOKEN_NAMES:
        if token_name in names:
            return None
    return {'evidence': 'missing_csrf_token', 'recommendation': 'Add anti-CSRF token in form'}
