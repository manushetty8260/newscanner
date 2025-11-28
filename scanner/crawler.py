import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup


def get_page(session, url):
    try:
        r = session.get(url, timeout=10)
        return r
    except Exception:
        return None


def is_same_domain(base, url):
    try:
        return urlparse(base).netloc == urlparse(url).netloc
    except Exception:
        return False


def extract_links(html, base):
    soup = BeautifulSoup(html, 'lxml')
    links = set()
    for a in soup.find_all('a', href=True):
        href = urljoin(base, a['href'])
        links.add(href)
    return links


def extract_forms(html, base):
    soup = BeautifulSoup(html, 'lxml')
    forms = []
    for form in soup.find_all('form'):
        f = {}
        f['action'] = urljoin(base, form.get('action') or '')
        f['method'] = (form.get('method') or 'get').lower()
        inputs = []
        for inp in form.find_all(['input', 'textarea', 'select']):
            name = inp.get('name')
            if not name:
                continue
            itype = inp.get('type', 'text')
            value = inp.get('value', '')
            inputs.append({'name': name, 'type': itype, 'value': value})
        f['inputs'] = inputs
        forms.append(f)
    return forms


def crawl(target, max_pages=30):
    session = requests.Session()
    visited = set()
    to_visit = {target}
    discovered = {'pages': [], 'forms': []}

    while to_visit and len(visited) < max_pages:
        url = to_visit.pop()
        if url in visited:
            continue
        visited.add(url)
        r = get_page(session, url)
        if not r or r.status_code >= 400:
            continue
        discovered['pages'].append({'url': url, 'status': r.status_code})
        links = extract_links(r.text, url)
        for l in links:
            if is_same_domain(target, l) and l not in visited:
                to_visit.add(l)
        forms = extract_forms(r.text, url)
        for f in forms:
            f['page'] = url
            discovered['forms'].append(f)
    return discovered
