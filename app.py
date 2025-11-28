from flask import Flask, render_template, request, redirect, url_for, send_from_directory
import os
import json
from scanner.core import run_scan

app = Flask(__name__)
REPORTS_DIR = os.path.join(os.path.dirname(__file__), 'reports')
if not os.path.exists(REPORTS_DIR):
    os.makedirs(REPORTS_DIR, exist_ok=True)


@app.route('/')
def index():
    # list reports
    reports = []
    for fn in sorted(os.listdir(REPORTS_DIR), reverse=True):
        if fn.endswith('.json'):
            path = os.path.join(REPORTS_DIR, fn)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    r = json.load(f)
                    reports.append({'file': fn, 'target': r.get('target'), 'timestamp': r.get('timestamp'), 'vulnerabilities': len(r.get('vulnerabilities', []))})
            except Exception:
                continue
    return render_template('index.html', reports=reports)


@app.route('/scan', methods=['POST'])
def scan():
    target = request.form.get('target')
    if not target:
        return redirect(url_for('index'))
    fn, report = run_scan(target, max_pages=30)
    return redirect(url_for('view_report', filename=os.path.basename(fn)))


@app.route('/reports/<filename>')
def view_report(filename):
    path = os.path.join(REPORTS_DIR, filename)
    if not os.path.exists(path):
        return 'Report not found', 404
    with open(path, 'r', encoding='utf-8') as f:
        report = json.load(f)
    return render_template('report.html', report=report)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
