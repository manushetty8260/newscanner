import time
import json
import os
import requests
from .crawler import crawl
from .detector import detect_xss, detect_sqli, detect_csrf
from .payloads import XSS_PAYLOADS, SQLI_PAYLOADS

REPORTS_DIR = os.path.join(os.path.dirname(__file__), '..', 'reports')
if not os.path.exists(REPORTS_DIR):
    os.makedirs(REPORTS_DIR, exist_ok=True)


def run_scan(target, max_pages=30):
    session = requests.Session()
    discovered = crawl(target, max_pages=max_pages)
    vulnerabilities = []

    # Check forms
    for form in discovered['forms']:
        # CSRF check
        csrf = detect_csrf(form)
        if csrf:
            vulnerabilities.append({
                'type': 'CSRF',
                'severity': 'Medium',
                'url': form.get('page'),
                'param': None,
                'evidence': csrf['evidence'],
                'recommendation': csrf.get('recommendation')
            })
        # XSS checks
        for payload in XSS_PAYLOADS:
            res = detect_xss(session, form, payload)
            if res:
                vulnerabilities.append({
                    'type': 'XSS',
                    'severity': 'High',
                    'url': form.get('page'),
                    'param': None,
                    'evidence': res['evidence'],
                    'response_snippet': res.get('response_snippet')
                })
        # SQLi checks
        for payload in SQLI_PAYLOADS:
            res = detect_sqli(session, form, payload)
            if res:
                vulnerabilities.append({
                    'type': 'SQLi',
                    'severity': 'High',
                    'url': form.get('page'),
                    'param': None,
                    'evidence': res['evidence'],
                    'response_snippet': res.get('response_snippet')
                })

    report = {
        'target': target,
        'timestamp': int(time.time()),
        'summary': {
            'pages': len(discovered['pages']),
            'forms': len(discovered['forms']),
            'vulnerabilities': len(vulnerabilities)
        },
        'vulnerabilities': vulnerabilities,
        'raw': discovered
    }

    filename = os.path.join(REPORTS_DIR, f"report_{report['timestamp']}.json")
    with open(filename, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2)

    return filename, report
