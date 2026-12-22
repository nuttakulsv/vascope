#!/usr/bin/env python3
"""รวมผลจากเครื่องมือสแกนใน <out_dir> แล้วออกรายงาน <out_dir>/report.xlsx

    .venv/bin/python report.py <out_dir> [--previous <report.xlsx รอบก่อน>]
    .venv/bin/python report.py --selftest

อ่านไฟล์ที่มีอยู่ใน out_dir ได้แก่ trivy.json, grype.json, nuclei.jsonl, zap.json, wapiti.json, gitleaks.json,
trufflehog.jsonl, testssl.json, nmap.xml, semgrep.json, sbom.cdx.json และ meta.json (targets, code_path, started,
finished, versions) โดย semgrep.json อาจเป็นผลจาก opengrep หรือ Semgrep CE
รุ่นที่หมดการสนับสนุน (EOL) ตรวจจาก sbom.cdx.json และ Dockerfile, compose, .nvmrc ใน code_path
--previous เทียบกับรายงานรอบก่อนสำหรับการทดสอบซ้ำ: ยังพบ / ใหม่ / แก้แล้ว / ไม่ได้ตรวจรอบนี้
"""
import gzip, html, json, os, re, stat, sys, tempfile, time, urllib.request, zipfile
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta
from urllib.parse import urlparse

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, 'cache')
SEV = ['Critical', 'High', 'Medium', 'Low', 'Info']
SEV_MAP = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'moderate': 'Medium',
           'low': 'Low', 'negligible': 'Info', 'info': 'Info', 'unknown': 'Info'}
CATS = ['Web', 'Network', 'Dependency', 'EOL', 'Code', 'Secret', 'TLS', 'Config']
# nuclei DAST templates often carry tags but no CWE; without one they cannot corroborate ZAP's CWE
TAG_CWE = {'sqli': 'CWE-89', 'xss': 'CWE-79', 'ssrf': 'CWE-918', 'lfi': 'CWE-22', 'ssti': 'CWE-1336',
           'redirect': 'CWE-601', 'xxe': 'CWE-611', 'crlf': 'CWE-93', 'cmdi': 'CWE-78'}
FEEDS = {'epss.csv.gz': 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
         'kev.json': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
         'eol.json': 'https://endoflife.date/api/v1/products/full'}
# OWASP Top 10:2025 with the CWEs each category maps, from the "List of Mapped CWEs" on its page
# (github.com/OWASP/Top10, 2025/docs/en). No CWE is in two categories.
OWASP = {
    'A01': ('Broken Access Control', '22 23 36 59 61 65 200 201 219 276 281 282 283 284 285 352 359 377 379 402 424 '
                                     '425 441 497 538 540 548 552 566 601 615 639 668 732 749 862 863 918 922 1275'),
    'A02': ('Security Misconfiguration', '5 11 13 15 16 260 315 489 526 547 611 614 776 942 1004 1174'),
    'A03': ('Software Supply Chain Failures', '447 1035 1104 1329 1357 1395'),
    'A04': ('Cryptographic Failures', '261 296 319 320 321 322 323 324 325 326 327 328 329 330 331 332 334 335 336 '
                                      '337 338 340 342 347 523 757 759 760 780 916 1240 1241'),
    'A05': ('Injection', '20 74 76 77 78 79 80 83 86 88 89 90 91 93 94 95 96 97 98 99 103 104 112 113 114 115 116 '
                         '129 159 470 493 500 564 610 643 644 917'),
    'A06': ('Insecure Design', '73 183 256 266 269 286 311 312 313 316 362 382 419 434 436 444 451 454 472 501 522 '
                               '525 539 598 602 628 642 646 653 656 657 676 693 799 807 841 1021 1022 1125'),
    'A07': ('Authentication Failures', '258 259 287 288 289 290 291 293 294 295 297 298 299 300 302 303 304 305 306 '
                                       '307 308 309 346 350 384 521 613 620 640 798 940 941 1390 1391 1392 1393'),
    'A08': ('Software or Data Integrity Failures', '345 353 426 427 494 502 506 509 565 784 829 830 915 926'),
    'A09': ('Security Logging & Alerting Failures', '117 221 223 532 778'),
    'A10': ('Mishandling of Exceptional Conditions', '209 215 234 235 248 252 274 280 369 390 391 394 396 397 460 '
                                                     '476 478 484 550 636 703 754 755 756'),
}
OWASP_CWE = {f'CWE-{c}': k for k, (_, cwes) in OWASP.items() for c in cwes.split()}
# a vulnerable or unsupported component is a supply chain risk whatever CWE the flaw inside it has
CAT_OWASP = {'Dependency': 'A03', 'EOL': 'A03'}
CAT_FALLBACK = {'Config': 'A02', 'TLS': 'A04'}  # Trivy misconfigurations carry no CWE; testssl not always


def sev(s):
    return SEV_MAP.get(str(s or '').lower(), 'Info')


def hostport(u):
    p = urlparse(u if '://' in u else '//' + u)
    port = p.port or {'https': 443, 'http': 80}.get(p.scheme)
    return f'{p.hostname}:{port}' if port else (p.hostname or u)


def strip_html(s):
    s = re.sub(r'</p>|<br\s*/?>', '\n', s or '')
    return html.unescape(re.sub(r'<[^>]+>', '', s)).strip()


def relpath(p, root):
    return os.path.relpath(p, root) if root and p.startswith(root) else p


def as_list(x):
    return x if isinstance(x, list) else [x] if x else []


def dep_fix(pkg, fixed):
    if fixed:
        return f'อัปเกรด {pkg} เป็นเวอร์ชัน {fixed} หรือใหม่กว่า'
    return 'ยังไม่มีเวอร์ชันที่แก้ไข: พิจารณาเปลี่ยน library หรือปิดการใช้งานส่วนที่มีช่องโหว่'


class Findings(dict):
    """dedupe key -> finding. ids maps (package, version, advisory id) -> key so Trivy's CVE meets Grype's GHSA."""
    SETS = ('cve', 'cwe', 'locs', 'adv')

    def __init__(self):
        super().__init__()
        self.ids = {}

    def add(self, key, tool, **f):
        old = self.get(key)
        if old is None:
            for k in self.SETS:
                f[k] = set(f.get(k) or ())
            f['tools'], f['evidence'] = {tool}, [f['evidence']] if f.get('evidence') else []
            self[key] = f
            return f
        old['tools'].add(tool)
        for k in self.SETS:
            old[k] |= set(f.get(k) or ())
        if f.get('evidence') and f['evidence'] not in old['evidence'] and len(old['evidence']) < 3:
            old['evidence'].append(f['evidence'])
        if SEV.index(f['severity']) < SEV.index(old['severity']):
            old['severity'] = f['severity']
        if (f.get('cvss') or 0) > (old.get('cvss') or 0):
            old['cvss'], old['vector'] = f['cvss'], f.get('vector')
        for k in ('description', 'fix', 'refs'):
            if not old.get(k) and f.get(k):
                old[k] = f[k]
        return old

    def add_dep(self, tool, pkg, ver, ids, **f):
        key = next((self.ids[(pkg, ver, i)] for i in ids if (pkg, ver, i) in self.ids), None)
        key = key or ('dep', pkg, ver, min(ids, key=lambda i: (not i.startswith('CVE-'), i)))
        for i in ids:
            self.ids[(pkg, ver, i)] = key
        return self.add(key, tool, category='Dependency', asset=f'{pkg}@{ver}', adv=ids,
                        cve={i for i in ids if i.startswith('CVE-')}, **f)


# ---------- parsers: one per tool output ----------

def load_trivy(F, path, root):
    for r in json.load(open(path)).get('Results') or []:
        tgt = r.get('Target', '')
        for v in r.get('Vulnerabilities') or []:
            score = vec = None
            for src in ['nvd', 'ghsa', *(v.get('CVSS') or {})]:
                c = (v.get('CVSS') or {}).get(src) or {}
                score, vec = c.get('V40Score') or c.get('V3Score'), c.get('V40Vector') or c.get('V3Vector')
                if score:
                    break
            pkg, ver, fixed = v['PkgName'], v['InstalledVersion'], v.get('FixedVersion')
            F.add_dep('trivy', pkg, ver, {v['VulnerabilityID']},
                      title=f"{pkg}@{ver}: {v.get('Title') or v['VulnerabilityID']}",
                      severity=sev(v.get('Severity')), description=v.get('Description', ''),
                      evidence=f"ติดตั้ง {ver} / แก้แล้วใน {fixed or 'ยังไม่มี'}", cwe=v.get('CweIDs'),
                      cvss=score, vector=vec, fix=dep_fix(pkg, fixed),
                      refs=as_list(v.get('PrimaryURL')), locs={v.get('PkgPath') or tgt})
        for m in r.get('Misconfigurations') or []:
            if m.get('Status', 'FAIL') == 'FAIL':
                F.add(('Config', tgt, m['ID']), 'trivy', category='Config', title=m.get('Title', m['ID']),
                      severity=sev(m.get('Severity')), asset=tgt, description=m.get('Description', ''),
                      evidence=m.get('Message', ''), fix=m.get('Resolution', ''), refs=as_list(m.get('PrimaryURL')))


def load_grype(F, path, root):
    for m in json.load(open(path)).get('matches', []):
        v, a, rel = m['vulnerability'], m['artifact'], m.get('relatedVulnerabilities') or []
        cv = max((c for x in [v, *rel] for c in x.get('cvss') or []), key=lambda c: c.get('version', ''), default={})
        fixes = v.get('fix', {}).get('versions') or []
        F.add_dep('grype', a['name'], a['version'], {v['id'], *(x['id'] for x in rel)},
                  title=f"{a['name']}@{a['version']}: {v['id']}", severity=sev(v.get('severity')),
                  description=v.get('description') or next((x['description'] for x in rel if x.get('description')), ''),
                  evidence=f"ติดตั้ง {a['version']} / แก้แล้วใน {', '.join(fixes) or 'ยังไม่มี'}",
                  cvss=(cv.get('metrics') or {}).get('baseScore'), vector=cv.get('vector'),
                  fix=dep_fix(a['name'], fixes[0] if fixes else None), refs=(v.get('urls') or [])[:3],
                  locs={l['path'] for l in a.get('locations') or [] if l.get('path')})


def load_nuclei(F, path, root):
    for line in open(path):
        if not line.strip():
            continue
        r = json.loads(line)
        i, url = r['info'], r.get('matched-at') or r.get('host', '')
        c, hp, mn = i.get('classification') or {}, hostport(url), r.get('matcher-name')
        cves = {x.upper() for x in c.get('cve-id') or []}
        cat = {'http': 'Web', 'headless': 'Web', 'ssl': 'TLS'}.get(r.get('type'), 'Network')
        ev = url + (f"\nextracted: {', '.join(r['extracted-results'])[:300]}" if r.get('extracted-results') else '')
        key = ('cve', hp, min(cves)) if cves else (cat, hp, 'nuclei', r['template-id'], mn)
        F.add(key, 'nuclei', category=cat, title=i.get('name', r['template-id']) + (f' ({mn})' if mn else ''),
              severity=sev(i.get('severity')), asset=hp, description=(i.get('description') or '').strip(),
              evidence=ev, cve=cves,
              cwe={x.upper() for x in c.get('cwe-id') or []} or {TAG_CWE[t] for t in i.get('tags') or [] if t in TAG_CWE},
              cvss=c.get('cvss-score'), vector=c.get('cvss-metrics'),
              fix=(i.get('remediation') or '').strip(), refs=as_list(i.get('reference')), locs={url})


def load_zap(F, path, root):
    for s in json.load(open(path)).get('site', []):
        hp = f"{s['@host']}:{s['@port']}"
        for a in s.get('alerts', []):
            if a.get('confidence') in ('0', 0):  # ZAP itself marked it a false positive
                continue
            inst = a.get('instances') or []
            ev = '\n'.join(' '.join(x for x in (i.get('method'), i.get('uri'),
                                                 i.get('param') and f"param={i['param']}",
                                                 i.get('attack') and f"attack={i['attack'][:100]}",
                                                 i.get('evidence') and f"evidence={i['evidence'][:150]}") if x)
                           for i in inst[:3])
            if int(a.get('count') or len(inst)) > 3:
                ev += f"\n... รวม {a['count']} จุด"
            cwe = str(a.get('cweid', ''))
            z = F.add(('Web', hp, 'zap', a.get('alertRef') or a['pluginid']), 'zap', category='Web', title=a['name'],
                      severity=SEV[4 - int(a['riskcode'])], asset=hp,  # ZAP riskcode 3..0 = High..Info
                      description=strip_html(a.get('desc')), evidence=ev,
                      cwe={f'CWE-{cwe}'} if cwe.isdigit() and cwe != '0' else set(),
                      fix=strip_html(a.get('solution')), refs=strip_html(a.get('reference')).split('\n'),
                      locs={i.get('uri') for i in inst})
            z['zap_conf'] = max(z.get('zap_conf', 0), int(a.get('confidence') or 0))


def load_wapiti(F, path, root):
    data = json.load(open(path))
    for name, items in data['vulnerabilities'].items():
        classification = data['classifications'][name]
        refs = classification.get('ref') or {}
        cwe = set(re.findall(r'CWE-\d+', ' '.join(refs)))
        for i in items:
            url, heuristic = i['url'], bool(i.get('heuristic'))
            hp = hostport(url)
            level = min(int(i['level']), 2) if heuristic else int(i['level'])
            F.add(('Web', hp, 'wapiti', name, heuristic), 'wapiti', category='Web', asset=hp,
                  title=f'Possible {name} (unconfirmed)' if heuristic else name,
                  severity=SEV[4 - level], description=classification.get('desc'), fix=classification.get('sol'),
                  refs=list(refs.values()), cwe=cwe, locs={url}, heuristic=heuristic,
                  evidence=f"{i['method']} {url} param={i['parameter']} {i['info']}")


def add_secret(F, tool, f, line, rule, verified):
    s = F.add(('Secret', f, line), tool, category='Secret', title=f'พบ secret ในไฟล์: {rule}', severity='Medium',
              asset=f'{f}:{line}', evidence=f'{tool}: {rule} (ค่า secret ถูกปิดบังในรายงาน)', cwe={'CWE-798'},
              description='พบข้อมูลลับ (เช่น API key, password, token, private key) ฝังอยู่ในไฟล์ '
                          'ผู้ที่เข้าถึง source code หรือไฟล์ที่ deploy แล้วสามารถนำไปใช้เข้าถึงระบบได้',
              fix='เพิกถอน (revoke) และออก secret ใหม่ทันที ย้ายไปเก็บใน environment variable '
                  'หรือ secret manager แล้วลบออกจากประวัติ git')
    s['verified'] = s.get('verified') or bool(verified)


def load_gitleaks(F, path, root):
    for g in json.load(open(path)) or []:
        add_secret(F, 'gitleaks', relpath(g['File'], root), g.get('StartLine'), g.get('RuleID'), False)


def load_trufflehog(F, path, root):
    for line in open(path):
        if line.strip():
            t = json.loads(line)  # Raw / RawV2 hold the secret itself: never copied anywhere
            d = next(iter(t.get('SourceMetadata', {}).get('Data', {}).values()), {})
            add_secret(F, 'trufflehog', relpath(d.get('file', '?'), root), d.get('line'),
                       t.get('DetectorName'), t.get('Verified'))


def load_testssl(F, path, root):
    # limit: written from the testssl.sh --jsonfile format, not yet run against a TLS target
    for t in json.load(open(path)):
        s = str(t.get('severity', '')).upper()
        if s in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
            hp = f"{str(t.get('ip', '')).split('/')[0]}:{t.get('port')}"
            F.add(('TLS', hp, t['id']), 'testssl', category='TLS', title=f"TLS: {t['id']}", severity=sev(s),
                  asset=hp, description=t.get('finding', ''), evidence=t.get('finding', ''),
                  cve=str(t.get('cve') or '').split(), cwe=str(t.get('cwe') or '').split(),
                  fix='ปิด protocol และ cipher ที่ไม่ปลอดภัย ตั้งค่า TLS ตาม Mozilla SSL Configuration (Intermediate)',
                  refs=['https://ssl-config.mozilla.org/'])


SAST_SEV = {'ERROR': 'High', 'WARNING': 'Medium', 'INFO': 'Low'}


def cwe_ids(values):
    return {f'CWE-{m}' for v in values for m in re.findall(r'CWE-?(\d+)', str(v), re.I)}


def load_semgrep(F, path, root):
    data = json.load(open(path))
    tool = 'opengrep' if data.get('engine') == 'opengrep' else 'semgrep'
    for r in data.get('results', []):
        rule, f, line = r['check_id'], relpath(r['path'], root), r['line']
        cwe = cwe_ids(r.get('cwe') or [])
        # title from the rule id and its CWE: the rule message can quote matched code, so scan.sh drops it
        name = rule.rsplit('.', 1)[-1].replace('-', ' ').replace('_', ' ')
        title = f"{name} ({str(r['cwe'][0]).split(':', 1)[-1].strip()})" if r.get('cwe') else name
        F.add(('Code', f, line, tuple(sorted(cwe)) or rule), tool, category='Code',
              title=title, severity=SAST_SEV.get(r.get('severity'), 'Low'),
              asset=f'{f}:{line}', evidence=f'{tool}: {rule}', cwe=cwe, refs=r.get('references') or [],
              locs={f'{f}:{line}'},
              description='พบรูปแบบโค้ดที่เสี่ยงจากการวิเคราะห์ source code (SAST) ต้องให้นักพัฒนาตรวจว่าข้อมูลจากผู้ใช้ไปถึงจุดนี้ได้จริง',
              fix='แก้ตามแนวทางของ CWE ที่ระบุ เช่น ใช้ parameterized query, encode output, ใช้อัลกอริทึมที่ปลอดภัย')


def load_nmap(F, path, root):
    for h in ET.parse(path).getroot().iter('host'):
        hn = h.find('hostnames/hostname')
        name = hn.get('name') if hn is not None else h.find('address').get('addr')
        for p in h.iter('port'):
            if p.find('state').get('state') != 'open':
                continue
            s = p.find('service')
            svc = ' '.join(filter(None, (s.get(k) for k in ('name', 'product', 'version', 'extrainfo')))) if s is not None else ''
            hp = f"{name}:{p.get('portid')}"
            F.add(('Network', hp, 'port'), 'nmap', category='Network', severity='Info', asset=hp,
                  title=f"Port เปิดอยู่: {p.get('portid')}/{p.get('protocol')} {svc}".strip(), evidence=svc,
                  description='พบ service เปิดรับการเชื่อมต่อจากเครือข่าย (asset inventory) ตรวจว่าจำเป็นต้องเปิดหรือไม่',
                  fix='ปิด service ที่ไม่ใช้ หรือจำกัดการเข้าถึงด้วย firewall เฉพาะผู้ที่จำเป็น')


LOADERS = [('trivy.json', load_trivy), ('grype.json', load_grype), ('nuclei.jsonl', load_nuclei),
           ('zap.json', load_zap), ('wapiti.json', load_wapiti), ('gitleaks.json', load_gitleaks),
           ('trufflehog.jsonl', load_trufflehog), ('testssl.json', load_testssl), ('nmap.xml', load_nmap),
           ('semgrep.json', load_semgrep)]


# ---------- EPSS + CISA KEV: whole feeds, cached a day, so client CVE lists never leave this machine ----------

def feed(name):
    p = os.path.join(CACHE, name)
    if not os.path.exists(p) or time.time() - os.path.getmtime(p) > 86400:
        os.makedirs(CACHE, exist_ok=True)
        try:
            req = urllib.request.Request(FEEDS[name], headers={'User-Agent': 'va-scan'})
            with urllib.request.urlopen(req, timeout=60) as r, open(p + '.tmp', 'wb') as o:
                o.write(r.read())
            os.replace(p + '.tmp', p)
        except OSError as e:
            print(f'warn: ดาวน์โหลด {name} ไม่สำเร็จ: {e}', file=sys.stderr)
    return p if os.path.exists(p) else None


def load_feeds(cves):
    epss, kev, info = {}, set(), {}
    if p := feed('epss.csv.gz'):
        with gzip.open(p, 'rt') as fh:
            info['epss'] = fh.readline().strip().lstrip('#')
            for row in fh:
                c, _, rest = row.partition(',')
                if c in cves:
                    epss[c] = float(rest.split(',')[0])
    if p := feed('kev.json'):
        k = json.load(open(p))
        kev = {v['cveID'] for v in k.get('vulnerabilities', [])}
        info['kev'] = f"catalog {k.get('catalogVersion')} ({str(k.get('dateReleased', ''))[:10]})"
    return epss, kev, info


# ---------- end of life: endoflife.date's whole dataset, cached a day, so the software list never leaves ----------

VERSION_FILES = {'.nvmrc': 'nodejs', '.node-version': 'nodejs', '.python-version': 'python'}
PRUNE = {'node_modules', '.git', 'vendor', 'dist', 'build', '.next', 'target', '.venv', 'venv', '__pycache__'}
# [ \t], not \s: a match must stay on one line, or blank lines make the search quadratic
IMAGE = re.compile(r'^[ \t]*(?:FROM[ \t]+(?:--platform=\S+[ \t]+)?|image:[ \t]*["\']?)([^\s"\'#]+)'
                   r'(?:[ \t]+AS[ \t]+([\w.-]+))?', re.M | re.I)
# a whole-line default of bounded length: anything else (two names, a $ in it) leaves the name unresolved
ARG = re.compile(r'^[ \t]*ARG[ \t]+(\w+)=(["\']?)([^\s"\'$]{1,128})\2[ \t]*$', re.M | re.I)
VAR = re.compile(r'\$(?:\{(\w+)\}|(\w+))')  # ${NODE:-20} and other modifier forms keep their $


def eol_data():
    p = feed('eol.json')
    try:
        return json.load(open(p)) if p else None
    except ValueError:
        return None


def image_keys(ref):
    """docker image reference -> (lookup keys, tag); the tag is '' when unknown: none, latest or a build variable"""
    path, _, tag = ref.split('@')[0].rpartition(':')
    if not path or '/' in tag:
        path, tag = ref.split('@')[0], ''
    if tag == 'latest':
        tag = ''
    parts = path.lower().split('/')
    if len(parts) > 1 and ('.' in parts[0] or ':' in parts[0] or parts[0] == 'localhost'):
        parts = parts[1:]  # registry host
    if len(parts) == 1:
        parts = ['library', *parts]
    return [f"pkg:docker/{'/'.join(parts)}"] + ([f'name:{parts[1]}'] if parts[0] == 'library' else []), tag


def small_text(path, root, limit):
    """a regular file inside the scanned tree, links resolved; None for a link out of it, a device, a FIFO,
    or a file longer than limit"""
    real = os.path.realpath(path)
    if os.path.commonpath([real, root]) != root:
        return None
    try:
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, errors='replace') as fh:
        text = fh.read(limit + 1) if stat.S_ISREG(os.fstat(fd).st_mode) else None
    return text if text is not None and len(text) <= limit else None


def components(out, root, skipped):
    """(lookup keys, version, where) for SBOM packages, Dockerfile and compose images, and runtime version files.
    Files that could not be read whole go to skipped: their versions are unknown, not clean."""
    p = os.path.join(out, 'sbom.cdx.json')
    stack = list(json.load(open(p)).get('components') or []) if os.path.exists(p) else []
    while stack:
        c = stack.pop()
        stack += c.get('components') or []
        purl = (c.get('purl') or '').split('?')[0].split('#')[0]
        if '@' in purl:
            base, ver = purl.rsplit('@', 1)
            yield [base.lower()], ver, next((x.get('value') for x in c.get('properties') or []
                                             if x.get('name') == 'syft:location:0:path'), '')
    if not (root and os.path.isdir(root)):
        return
    real = os.path.realpath(root)
    for d, dirs, files in os.walk(root, onerror=lambda e: skipped.append(cut(relpath(str(e.filename), root), 120))):
        dirs[:] = [x for x in dirs if x not in PRUNE]
        for name in files:
            path, low = os.path.join(d, name), name.lower()
            docker = low.startswith('dockerfile') or low.endswith('.dockerfile') or \
                re.fullmatch(r'(docker-)?compose[\w.-]*\.ya?ml', low)
            if name not in VERSION_FILES and not docker:
                continue
            text = small_text(path, real, 1 << 20 if docker else 200)
            if text is None:
                skipped.append(cut(relpath(path, root), 120))
            elif docker:
                # only an ARG before the first FROM can be used in a FROM line
                first = re.search(r'^[ \t]*FROM[ \t]', text, re.M | re.I)
                args = {k: v for k, _, v in ARG.findall(text[:first.start()] if first else '')}
                stages = {'scratch'}
                for ref, stage in IMAGE.findall(text):
                    if len(ref) <= 256 and ref.count('$') <= 4:  # bounds what substitution can build
                        ref = VAR.sub(lambda m: args.get(m[1] or m[2], m[0]), ref)
                    if '$' in ref or len(ref) > 256:  # a variable with no default, or no plausible image
                        skipped.append(cut(f'{relpath(path, root)} ({ref})', 120))
                    elif ref.lower() not in stages:  # a name only an earlier FROM ... AS gave is a stage
                        keys, tag = image_keys(ref)
                        yield keys, tag, f'{relpath(path, root)} ({ref})'
                    if stage:
                        stages.add(stage.lower())
            else:
                yield [f'name:{VERSION_FILES[name]}'], (text.splitlines() or [''])[0].strip(), relpath(path, root)


def release(product, ver):
    """the support cycle of a version: the longest cycle name that prefixes it, or a matching codename"""
    m = re.match(r'v?(\d+(?:\.\d+)*)', ver)
    if m:
        v = m.group(1)
        return max((r for r in product['releases'] if v == r['name'] or v.startswith(r['name'] + '.')),
                   key=lambda r: len(r['name']), default=None)
    word = ver.split('-')[0].lower()
    return next((r for r in product['releases'] if (r.get('codename') or '').lower().split()[:1] == [word]), None)


def load_eol(F, out, root):
    data = eol_data()
    if not data:
        return None
    index = {}
    for p in data['result']:
        for i in p.get('identifiers') or []:
            if i.get('type') == 'purl':
                index.setdefault(i['id'].split('@')[0].lower(), p)
        for n in [p['name'], *(p.get('aliases') or [])]:
            index.setdefault(f'name:{n.lower()}', p)
    today, horizon = date.today().isoformat(), (date.today() + timedelta(days=730)).isoformat()
    checked, skipped, unsure = 0, [], set()
    for keys, ver, where in components(out, root, skipped):
        p = next((index[k] for k in keys if k in index), None)
        if not p:
            continue
        r = release(p, ver)
        # ${VERSION}, latest, lts/*, or older than every cycle listed: earlier findings cannot be shown fixed
        if not r:
            unsure.add(p.get('label') or p['name'])
            continue
        checked += 1
        end = r.get('eolFrom')
        ended = bool(r.get('isEol') or end and end <= today)
        if not ended and not (end and end <= horizon):
            continue
        # newer cycles supported longer than this one; prefer an LTS that outlasts the two-year horizon
        later = [x for x in p['releases'] if (x.get('releaseDate') or '') > (r.get('releaseDate') or '')
                 and not x.get('isEol') and (ended or not x.get('eolFrom') or x['eolFrom'] > end)]
        if not ended and not later:
            continue  # short-lived cycles (Spring Boot, Next.js): the newest one is as good as it gets
        label, cycle = p.get('label') or p['name'], r['name']
        to = next((x for x in later if x.get('isLts') and (not x.get('eolFrom') or x['eolFrom'] > horizon)),
                  later[0] if later else None)
        paid = f" (ผู้พัฒนามี extended support แบบเสียเงินถึง {r['eoesFrom']})" \
            if r.get('eoesFrom') and r['eoesFrom'] > today else ''
        F.add(('EOL', p['name'], cycle), 'endoflife.date', category='EOL', asset=f'{label} {cycle}',
              severity='High' if ended else 'Low',
              title=f'{label} {cycle} ' + ('หมดการสนับสนุนแล้ว' + (f' ({end})' if end else '') if ended
                                           else f'จะหมดการสนับสนุนวันที่ {end}'),
              description=('ผู้พัฒนาหยุดออกแพตช์ความปลอดภัยให้รุ่นนี้แล้ว ช่องโหว่ที่พบหลังจากนี้จะไม่ถูกแก้' if ended else
                           f'ผู้พัฒนาจะหยุดออกแพตช์ความปลอดภัยให้รุ่นนี้วันที่ {end} ภายใน 2 ปีนับจากวันที่สแกน '
                           'ควรวางแผนอัปเกรด') + paid,
              evidence=f"{ver} ที่ {where or 'SBOM'}", cwe={'CWE-1104'}, locs={where} if where else set(),
              fix=f"อัปเกรดเป็น {label} {to['name']} หรือใหม่กว่า" if to else
              f'เปลี่ยนไปใช้ซอฟต์แวร์ที่ยังได้รับการสนับสนุนแทน {label}',
              refs=[f"https://endoflife.date/{p['name']}"])
    note = (f", ตรวจไม่ครบ {len(skipped)} รายการ: {', '.join(skipped[:3])}" if skipped else '') + \
        (f", เทียบรุ่นไม่ได้: {', '.join(sorted(unsure)[:5])}" if unsure else '')
    return f"endoflife.date {str(data.get('generated_at', ''))[:10]}: เทียบรุ่นได้ {checked} รายการ{note}", \
        not skipped, unsure


def owasp(f):
    if f['category'] in CAT_OWASP:
        ids = {CAT_OWASP[f['category']]}
    else:
        ids = {OWASP_CWE[c] for c in f['cwe'] if c in OWASP_CWE} or \
              ({CAT_FALLBACK[f['category']]} if f['category'] in CAT_FALLBACK else set())
    return ', '.join(f'{k} {OWASP[k][0]}' for k in sorted(ids))


def finalize(F, epss, kev):
    web = {}
    for f in F.values():
        if f['category'] == 'Web' and not f.get('heuristic'):
            for c in f['cwe']:
                web.setdefault((f['asset'], c), set()).update(f['tools'])
    for f in F.values():
        if f['category'] == 'Secret':
            f['severity'] = 'Critical' if f.get('verified') else 'High' if len(f['tools']) > 1 else 'Medium'
        f['seen'] = set(f['tools'])
        if f['category'] == 'Web' and not f.get('heuristic'):
            # limit: same host + same CWE counts as corroboration; loose for broad CWEs, use a rule map if it misleads
            for c in f['cwe']:
                f['seen'] |= web[(f['asset'], c)]
        scores = [epss[c] for c in f['cve'] if c in epss]
        f['epss'] = max(scores) if scores else None  # missing stays blank, never 0
        f['kev'] = bool(f['cve'] & kev)
        f['owasp'] = owasp(f)
    return sorted(F.values(), key=lambda f: (not f['kev'], SEV.index(f['severity']), -(f['epss'] or 0),
                                             -len(f['seen']), -(f.get('cvss') or 0)))


# ---------- Excel ----------

FONT = 'Arial'
FS = 'รายการช่องโหว่'
SEV_STYLE = {'Critical': ('C00000', 'FFFFFF'), 'High': ('E26B0A', 'FFFFFF'), 'Medium': ('FFC000', '000000'),
             'Low': ('9BC2E6', '000000'), 'Info': ('D9D9D9', '000000')}
COLS = [('ลำดับ', 7), ('ระดับ', 10), ('ประเภท', 12), ('เรื่อง', 42), ('Asset ที่พบ', 28), ('รายละเอียด', 60),
        ('หลักฐาน', 50), ('วิธีแก้', 50), ('CVE / Advisory', 20), ('CWE', 11), ('OWASP Top 10:2025', 22),
        ('CVSS', 7), ('EPSS', 8), ('CISA KEV', 9), ('เครื่องมือที่พบ', 16), ('ความน่าเชื่อถือ', 26), ('สถานะ', 16),
        ('อ้างอิง', 45)]
IDX = {name: i for i, (name, _) in enumerate(COLS, 1)}
COL = {name: get_column_letter(i) for name, i in IDX.items()}
STATUS = ['ยังไม่ยืนยัน', 'ยืนยันแล้ว', 'False positive', 'แก้แล้ว', 'ยอมรับความเสี่ยง']
KEEP = ('ยืนยันแล้ว', 'False positive', 'ยอมรับความเสี่ยง')  # reviewer verdicts carried over by --previous
CS = 'เทียบรอบก่อน'
MODE = 'โหมดสแกนเว็บ'  # read back by --previous: a web finding is fixed only under equal or wider coverage
DIFF = ['ยังพบ', 'ใหม่', 'แก้แล้ว', 'ไม่ได้ตรวจรอบนี้']
LEGEND = [
    ('Critical', 'ถูกโจมตีได้ง่ายและกระทบรุนแรง ต้องแก้ทันที'),
    ('High', 'กระทบรุนแรง ควรแก้ภายในรอบใกล้ที่สุด'),
    ('Medium', 'ต้องมีเงื่อนไขเพิ่มจึงจะโจมตีได้ หรือผลกระทบจำกัด วางแผนแก้'),
    ('Low', 'ผลกระทบต่ำ แก้เมื่อสะดวก'),
    ('Info', 'ข้อมูลประกอบ ไม่ใช่ช่องโหว่โดยตรง'),
    ('Secret', 'Critical = ทดสอบแล้วว่ายังใช้งานได้ / High = พบโดย 2 เครื่องมือ / Medium = พบโดยเครื่องมือเดียว'),
    ('ความน่าเชื่อถือ', 'สูง = พบโดยเครื่องมือ 2 ตัวขึ้นไป หรือ ZAP มั่นใจระดับ Medium ขึ้นไป '
                      '(ผล ZAP ที่มีความรุนแรงระดับ High และความมั่นใจตั้งแต่ Medium ขึ้นไปถูกต้อง 98.5% '
                      'ในการทดสอบ OWASP Benchmark ด้วยชุด rule มาตรฐานของ ZAP) / '
                      'ต่ำ = Wapiti อนุมานจากการตอบสนองที่เปลี่ยนไป อาจเป็นช่องโหว่ชนิดอื่น / '
                      'ต้องตรวจสอบ = กรณีอื่น ต้องให้คนยืนยันก่อนใส่รายงาน'),
    ('EPSS', 'โอกาสที่ช่องโหว่จะถูกนำไปโจมตีจริงใน 30 วันข้างหน้า (FIRST.org)'),
    ('CISA KEV', 'ช่องโหว่ที่มีหลักฐานว่ากำลังถูกโจมตีจริง ควรแก้ก่อนข้ออื่น'),
    ('ลำดับ', 'เรียงตาม CISA KEV, ระดับ, EPSS, จำนวนเครื่องมือที่พบ แล้วจึง CVSS'),
    ('สถานะ', f'ผู้ตรวจเลือกในคอลัมน์ "สถานะ" ของแผ่น {FS}: ' + ' / '.join(STATUS)),
    ('OWASP Top 10:2025', 'จับคู่จาก CWE ตามตารางของ OWASP / Dependency และ EOL จัดเป็น A03 / Config ที่ไม่มี CWE '
                          'จัดเป็น A02 และ TLS เป็น A04 / เครื่องมืออัตโนมัติตรวจ A01 (สิทธิ์ตามบทบาท, IDOR), A06, '
                          'A09 และ A10 ได้เพียงบางส่วน ต้องให้คนตรวจเพิ่ม'),
    ('EOL', 'High = ผู้พัฒนาหยุดออกแพตช์ความปลอดภัยให้รุ่นนั้นแล้ว / Low = จะหยุดภายใน 2 ปีนับจากวันที่สแกน '
            '(ข้อมูลรอบการสนับสนุนจาก endoflife.date)'),
    (CS, 'เมื่อใช้ --previous: ยังพบ / ใหม่ / แก้แล้ว / ไม่ได้ตรวจรอบนี้ (เครื่องมือที่เคยพบไม่ได้รันสำเร็จ '
         'หรือ asset อยู่นอกขอบเขตรอบนี้) และคงสถานะ ' + ', '.join(KEEP) + ' จากรอบก่อน'),
    ('ข้อจำกัด', 'VA ไม่ใช่ pentest / ผลถูกต้อง ณ วันที่สแกนเท่านั้น / ข้อ High และ Critical ต้องยืนยันโดยคนก่อนส่งรายงาน'),
]


def advisories(f):
    return ', '.join((sorted(f['cve']) or sorted(f['adv']))[:5])


XML_BAD = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]')  # not allowed in XML 1.0


def clean(v):
    """a control character, lone surrogate (an undecodable file name) or U+FFFE in scanner text or a file
    name would cost the whole report: openpyxl or the XML writer refuses it"""
    return XML_BAD.sub('?', v) if isinstance(v, str) else v


def cut(s, n):
    s = str(s or '').strip()
    return s if len(s) <= n else s[:n] + ' …'


def style(cell, bold=False, fill=None, color='000000', size=10, wrap=True):
    cell.font = Font(name=FONT, bold=bold, color=color, size=size)
    cell.alignment = Alignment(wrap_text=wrap, vertical='top')
    if fill:
        cell.fill = PatternFill('solid', fgColor=fill)
    return cell


def literal(cell):
    if isinstance(cell.value, str) and cell.value.startswith('='):
        cell.data_type = 's'  # scanner output is data: never let it become a formula
    return cell


def header(ws, row, names):
    for c, name in enumerate(names, 1):
        style(ws.cell(row, c, name), bold=True, fill='1F4E78', color='FFFFFF')


def write_xlsx(path, rows, meta, info, tools, diff=None):
    wb = Workbook()
    ss, ws = wb.active, wb.create_sheet(FS)
    ss.title = 'สรุป'

    header(ws, 1, [n for n, _ in COLS])
    for c, (_, w) in enumerate(COLS, 1):
        ws.column_dimensions[get_column_letter(c)].width = w
    for n, f in enumerate(rows, 1):
        ev = '\n'.join(f['evidence'])
        if f['category'] == 'Dependency' and f['locs']:
            locs = sorted(f['locs'])
            ev += f"\nพบที่: {', '.join(locs[:3])}" + (f' (+{len(locs) - 3})' if len(locs) > 3 else '')
        seen = len(f['seen'])
        zap_conf = f.get('zap_conf', 0)
        if f.get('heuristic'):
            confidence = 'ต่ำ: Wapiti อนุมานจากการตอบสนองที่เปลี่ยนไป อาจเป็นช่องโหว่ชนิดอื่น'
        elif seen > 1:
            confidence = f'สูง: พบโดย {seen} เครื่องมือ'
        elif zap_conf >= 2:
            level = {2: 'Medium', 3: 'High', 4: 'Confirmed'}[zap_conf]
            confidence = f'สูง: ZAP มั่นใจระดับ {level}'
        else:
            confidence = 'ต้องตรวจสอบ: พบโดยเครื่องมือเดียว'
        vals = [n, f['severity'], f['category'], f['title'], f['asset'], cut(f.get('description'), 800),
                cut(ev, 600), cut(f.get('fix'), 600), advisories(f),
                ', '.join(sorted(f['cwe'])[:3]), f['owasp'], f.get('cvss'), f['epss'], 'ใช่' if f['kev'] else '',
                ', '.join(sorted(f['tools'])),
                confidence,
                f.get('status', STATUS[0]), '\n'.join([r for r in f.get('refs') or [] if r][:3])]
        for c, v in enumerate(vals, 1):
            literal(style(ws.cell(n + 1, c, clean(v))))
        fill, color = SEV_STYLE[f['severity']]
        style(ws.cell(n + 1, 2), bold=True, fill=fill, color=color)
        ws.cell(n + 1, IDX['CVSS']).number_format = '0.0'
        ws.cell(n + 1, IDX['EPSS']).number_format = '0.0%'
    last = len(rows) + 1
    ws.freeze_panes = 'E2'
    ws.auto_filter.ref = f'A1:{get_column_letter(len(COLS))}{last}'
    dv = DataValidation(type='list', formula1='"' + ','.join(STATUS) + '"', allow_blank=True)
    dv.add(f"{COL['สถานะ']}2:{COL['สถานะ']}{max(last, 2)}")
    ws.add_data_validation(dv)

    if diff is not None:
        cs = wb.create_sheet(CS)
        header(cs, 1, ['ผลเทียบรอบก่อน', 'ระดับ', 'ประเภท', 'เรื่อง', 'Asset ที่พบ', 'สถานะในรายงานรอบก่อน'])
        for c, w in zip('ABCDEF', (18, 10, 12, 60, 30, 22)):
            cs.column_dimensions[c].width = w
        for n, v in enumerate(diff, 2):
            for c, x in enumerate(v, 1):
                literal(style(cs.cell(n, c, clean(x))))  # rows from the earlier file are data too
            if v[1] in SEV_STYLE:
                fill, color = SEV_STYLE[v[1]]
                style(cs.cell(n, 2), bold=True, fill=fill, color=color)
        cs.freeze_panes = 'A2'
        cs.auto_filter.ref = f'A1:F{len(diff) + 1}'

    ss.column_dimensions['A'].width = 46
    for c in range(2, len(CATS) + 3):
        ss.column_dimensions[get_column_letter(c)].width = 13
    wide = len(CATS) + 2  # last column of the count table: merged text cells stretch to it

    def line(r, label, value, bold=False):
        style(ss.cell(r, 1, label), bold=True)
        style(ss.cell(r, 2, clean(value)), bold=bold)
        ss.merge_cells(start_row=r, start_column=2, end_row=r, end_column=wide)

    style(ss.cell(1, 1, 'รายงานผลการประเมินช่องโหว่ (Vulnerability Assessment)'), bold=True, size=14, wrap=False)
    r = 3
    for label, value in [('เป้าหมาย', ', '.join(meta.get('targets', [])) or '-'),
                         ('อ้างอิงการอนุญาต', meta.get('auth_ref') or '-'),
                         ('Source code', meta.get('code_path') or '-'),
                         ('ช่วงเวลาสแกน', f"{meta.get('started', '-')} ถึง {meta.get('finished', '-')}"),
                         ('วันที่ออกรายงาน', datetime.now().strftime('%Y-%m-%d %H:%M')),
                         ('ข้อมูล EPSS', info.get('epss', 'ไม่ได้ดึงข้อมูล')),
                         ('ข้อมูล CISA KEV', info.get('kev', 'ไม่ได้ดึงข้อมูล')),
                         ('ข้อมูล EOL', info.get('eol', 'ไม่ได้ตรวจ')),
                         *([(MODE, web_mode(meta))] if meta.get('targets') else []),
                         *([('รายงานรอบก่อน', info['previous'])] if 'previous' in info else [])]:
        line(r, label, value)
        literal(ss.cell(r, 2))
        r += 1

    r += 1
    style(ss.cell(r, 1, 'จำนวนช่องโหว่ แยกตามระดับและประเภท'), bold=True)
    head = r + 1
    header(ss, head, ['ระดับ', *CATS, 'รวม'])
    rng = lambda name: f"'{FS}'!${COL[name]}:${COL[name]}"
    for i, s in enumerate(SEV, 1):
        r = head + i
        fill, color = SEV_STYLE[s]
        style(ss.cell(r, 1, s), bold=True, fill=fill, color=color)
        for c in range(2, len(CATS) + 2):
            style(ss.cell(r, c, f"=COUNTIFS({rng('ระดับ')},$A{r},{rng('ประเภท')},{get_column_letter(c)}${head})"))
        style(ss.cell(r, wide, f'=SUM(B{r}:{get_column_letter(wide - 1)}{r})'), bold=True)
    r += 1
    style(ss.cell(r, 1, 'รวม'), bold=True)
    for c in range(2, wide + 1):
        L = get_column_letter(c)
        style(ss.cell(r, c, f'=SUM({L}{head + 1}:{L}{r - 1})'), bold=True)

    r += 2
    line(r, 'ต้องให้คนตรวจสอบ (ไม่นับ Info)',
         f"=COUNTIFS({rng('ความน่าเชื่อถือ')},\"ต้องตรวจสอบ*\",{rng('ระดับ')},\"<>Info\")"
         f"+COUNTIFS({rng('ความน่าเชื่อถือ')},\"ต่ำ:*\",{rng('ระดับ')},\"<>Info\")", bold=True)
    line(r + 1, 'อยู่ใน CISA KEV (กำลังถูกโจมตีจริง)', f"=COUNTIF({rng('CISA KEV')},\"ใช่\")", bold=True)
    r += 1
    if diff is not None:
        for label in DIFF:
            r += 1
            line(r, f'{label} (เทียบรายงานรอบก่อน)', f"=COUNTIF('{CS}'!$A:$A,\"{label}\")", bold=True)

    r += 2
    style(ss.cell(r, 1, 'จำนวนช่องโหว่ตาม OWASP Top 10:2025'), bold=True)
    head = r + 1
    header(ss, head, ['หมวด', *SEV, 'รวม'])
    for i, (k, (name, _)) in enumerate(OWASP.items(), 1):
        r = head + i
        style(ss.cell(r, 1, f'{k} {name}'))
        for c in range(2, len(SEV) + 2):
            style(ss.cell(r, c, f"=COUNTIFS({rng('OWASP Top 10:2025')},\"*{k}*\",{rng('ระดับ')},"
                                f"{get_column_letter(c)}${head})"))
        style(ss.cell(r, len(SEV) + 2, f'=SUM(B{r}:{get_column_letter(len(SEV) + 1)}{r})'), bold=True)

    r += 2
    header(ss, r, ['เครื่องมือ', 'เวอร์ชัน'])
    for c, name in ((wide - 1, 'สถานะการรัน'), (wide, 'จำนวนที่พบ')):
        style(ss.cell(r, c, name), bold=True, fill='1F4E78', color='FFFFFF')
    ss.merge_cells(start_row=r, start_column=2, end_row=r, end_column=wide - 2)
    ran = meta.get('tools', {})
    for t in [*tools, *(t for t in ran if t not in tools and t != 'report')]:
        r += 1
        status = ran.get(t, {}).get('status', 'imported')
        version = meta.get('versions', {}).get(t, '-')
        # the SAST stage keeps the key 'semgrep'; its findings carry the engine that ran ('opengrep 2.2.0 ...')
        label = 'opengrep' if t == 'semgrep' and str(version).startswith('opengrep') else t
        style(ss.cell(r, 1, clean(label)))
        style(ss.cell(r, 2, clean(version)))
        ss.merge_cells(start_row=r, start_column=2, end_row=r, end_column=wide - 2)
        bad = status not in ('success', 'imported', 'skipped')
        style(ss.cell(r, wide - 1, status), bold=bad, fill='F4B084' if bad else None)
        style(ss.cell(r, wide, f"=COUNTIF({rng('เครื่องมือที่พบ')},\"*{label}*\")"))

    r += 2
    style(ss.cell(r, 1, 'คำอธิบาย'), bold=True)
    for label, text in LEGEND:
        r += 1
        line(r, label, text)
        if label in SEV_STYLE:
            fill, color = SEV_STYLE[label]
            style(ss.cell(r, 1), bold=True, fill=fill, color=color)
    wb.save(path)


def web_mode(meta):
    return f"{'active' if meta.get('active') else 'passive'} / " \
           f"{'authenticated' if meta.get('authenticated') else 'unauthenticated'}"


def overlap(a, b):
    return not a or not b or bool(set(a.split(', ')) & set(b.split(', ')))


def scanned(out):
    """web origins that answered and hosts nmap found up this round: the only places a fix can show"""
    p = os.path.join(out, 'httpx.json')
    sites = {hostport(x['url']) for x in (json.load(open(p)) if os.path.exists(p) else None) or []
             if isinstance(x, dict) and isinstance(x.get('url'), str)}
    up, p = set(), os.path.join(out, 'nmap.xml')
    if os.path.exists(p) and os.path.getsize(p):
        for h in ET.parse(p).getroot().iter('host'):
            # scan.sh runs nmap with -Pn, which marks every host up: only an open port shows it answered
            if any(s.get('state') == 'open' for s in h.iter('state')):
                up |= {a.get('addr') for a in h.iter('address')} | {n.get('name') for n in h.iter('hostname')}
    return sites, up


def compare(rows, previous, ran, meta, out, unsure=()):
    """each finding against an earlier report.xlsx: still found, new, fixed, or not checked this round"""
    from openpyxl import load_workbook
    wb = load_workbook(previous, read_only=True)
    sheet = wb[FS].iter_rows(values_only=True)
    ix = {name: i for i, name in enumerate(next(sheet))}
    pool = [v for v in sheet if v[ix['ประเภท']]]
    # a report without the line (older VAScope) may have been active and authenticated: assume it was
    before = next((str(r[1]) for r in wb['สรุป'].iter_rows(max_col=2, values_only=True) if r[0] == MODE), None) \
        if 'สรุป' in wb.sheetnames else None
    wb.close()
    # titles repeat (one package's CVEs, ZAP's and Wapiti's SQL Injection), so match on advisory and tools first,
    # then looser, a whole pass per level so a loose match never takes a row another finding matches exactly
    cols = ('ประเภท', 'เรื่อง', 'Asset ที่พบ', 'CVE / Advisory', 'เครื่องมือที่พบ')
    found = {}
    for n in (5, 4, 3):
        for i, f in enumerate(rows):
            if i not in found:
                want = (f['category'], f['title'], f['asset'], advisories(f), ', '.join(sorted(f['tools'])))
                # the loosest level still needs a shared advisory, so a different CVE never inherits a verdict
                v = next((v for v in pool if tuple(v[ix[c]] or '' for c in cols[:n]) == want[:n]
                          and overlap(v[ix['CVE / Advisory']] or '', want[3])), None)
                if v is not None:
                    pool.remove(v)
                    found[i] = v, n
    diff = []
    for i, f in enumerate(rows):
        v, n = found.get(i, (None, 0))
        if v and n >= 4 and v[ix['สถานะ']] in KEEP:  # verdicts carry over only on the same advisories
            f['status'] = v[ix['สถานะ']]
        diff.append(('ยังพบ' if v else 'ใหม่', f['severity'], f['category'], f['title'], f['asset'],
                     v[ix['สถานะ']] if v else None))
    # a site that was down this round, or a target that was only requested, proves nothing
    sites, up = scanned(out)
    was = (before or 'active / authenticated').split(' / ')
    covers = (meta.get('active') or was[0] != 'active') and (meta.get('authenticated') or was[-1] != 'authenticated')
    for v in pool:
        # fixed only when a tool that found it ran cleanly over the same scope; anything else is not proof
        cat, asset = v[ix['ประเภท']], str(v[ix['Asset ที่พบ']])
        tools = {t.strip() for t in str(v[ix['เครื่องมือที่พบ']] or '').split(',')}
        if cat in ('Web', 'TLS'):
            scope = asset in sites and (covers or cat == 'TLS')
        elif cat == 'Network':  # a port gone from naabu's top-100 sweep of a host that answered
            scope = asset.rsplit(':', 1)[0] in up and \
                (meta.get('tools') or {}).get('naabu', {}).get('status') == 'success'
        else:
            scope = bool(meta.get('code_path')) and not (cat == 'EOL' and asset.rsplit(' ', 1)[0] in unsure)
        diff.append(('แก้แล้ว' if tools & ran and scope else 'ไม่ได้ตรวจรอบนี้', v[ix['ระดับ']], cat, v[ix['เรื่อง']],
                     asset, v[ix['สถานะ']]))
    return sorted(diff, key=lambda d: (DIFF.index(d[0]), SEV.index(d[1]) if d[1] in SEV else len(SEV)))


def build(out, previous=None):
    mp = os.path.join(out, 'meta.json')
    meta = json.load(open(mp)) if os.path.exists(mp) else {}
    F, tools = Findings(), []
    for name, fn in LOADERS:
        p = os.path.join(out, name)
        if os.path.exists(p) and os.path.getsize(p):
            fn(F, p, meta.get('code_path'))
            tools.append(name.split('.')[0])
    epss, kev, info = load_feeds({c for f in F.values() for c in f['cve']})
    # an optional check must not cost the report: a failure is printed and shown on the summary sheet
    eol_whole, eol_unsure = False, set()
    try:
        if eol := load_eol(F, out, meta.get('code_path')):
            info['eol'], eol_whole, eol_unsure = eol
            tools.append('endoflife.date')
    except (KeyError, TypeError, AttributeError, ValueError, OSError) as e:
        info['eol'] = f'ตรวจไม่สำเร็จ ({type(e).__name__})'
        print(f'warn: ตรวจ EOL ไม่สำเร็จ: {type(e).__name__}', file=sys.stderr)
    rows = finalize(F, epss, kev)
    diff = None
    if previous:
        # a scan.sh run records every stage: a tool it does not list did not run. Raw output without
        # meta.json has no statuses, so the outputs present are all there is to go on.
        status = meta.get('tools')
        ran = {t for t in tools if not status or status.get(t, {}).get('status') == 'success'}
        ran |= {'opengrep'} if 'semgrep' in ran else set()  # the SAST stage is keyed semgrep whichever engine ran
        # end-of-life findings come from the SBOM and the source tree: both must be there this round
        eol_full = eol_whole and os.path.exists(os.path.join(out, 'sbom.cdx.json')) and \
            os.path.isdir(meta.get('code_path') or '')
        ran = ran - {'endoflife.date'} | ({'endoflife.date'} if 'endoflife.date' in tools and eol_full else set())
        try:
            diff = compare(rows, previous, ran, meta, out, eol_unsure)
            info['previous'] = os.path.basename(previous)
        except Exception as e:  # openpyxl raises many types for a file that is not a VAScope report
            info['previous'] = f'อ่านไม่ได้: {os.path.basename(previous)} ({type(e).__name__})'
            print(f'warn: อ่านรายงานรอบก่อนไม่ได้: {type(e).__name__}', file=sys.stderr)
    path = os.path.join(out, 'report.xlsx')
    write_xlsx(path, rows, meta, info, tools, diff)
    return path, rows


def selftest():
    global load_feeds, eol_data
    load_feeds = lambda cves: ({}, set(), {})
    soon = (date.today() + timedelta(days=200)).isoformat()
    eol_data = lambda: {'generated_at': '2099-01-01T00:00:00Z', 'result': [
        {'name': 'nodejs', 'label': 'Node.js', 'identifiers': [{'type': 'purl', 'id': 'pkg:docker/library/node'}],
         'releases': [{'name': '24', 'isLts': True, 'isEol': False, 'eolFrom': '2099-04-30', 'releaseDate': '2025-05-06'},
                      {'name': '18', 'isLts': True, 'isEol': True, 'eolFrom': '2025-04-30', 'releaseDate': '2022-04-19'}]},
        {'name': 'nextjs', 'label': 'Next.js', 'identifiers': [{'type': 'purl', 'id': 'pkg:npm/next'}],
         'releases': [{'name': '15', 'isEol': False, 'eolFrom': '2099-01-01', 'releaseDate': '2024-10-21'},
                      {'name': '14', 'isEol': False, 'eolFrom': soon, 'eoesFrom': '2099-01-01',
                       'releaseDate': '2023-10-26'}]},
        {'name': 'debian', 'label': 'Debian', 'releases': [
            {'name': '12', 'codename': 'Bookworm', 'isEol': True, 'eolFrom': '2020-01-01', 'releaseDate': '2023-06-10'}]},
        {'name': 'spring-boot', 'label': 'Spring Boot',
         'identifiers': [{'type': 'purl', 'id': 'pkg:maven/org.springframework.boot/spring-boot'}],
         'releases': [{'name': '4.2', 'isEol': False, 'eolFrom': soon, 'releaseDate': '2026-11-30'},
                      {'name': '3.5', 'isEol': True, 'eolFrom': '2026-06-30', 'releaseDate': '2025-05-22'},
                      # an older cycle with longer (paid) support is never the advice
                      {'name': '2.7', 'isLts': True, 'isEol': False, 'eolFrom': '2099-01-01',
                       'releaseDate': '2022-05-19'}]}]}
    d = tempfile.mkdtemp()
    src = os.path.join(d, 'src')
    os.makedirs(os.path.join(src, 'node_modules', 'x'))

    def w(name, obj):
        with open(os.path.join(d, name), 'w') as fh:
            fh.write(obj if isinstance(obj, str) else json.dumps(obj))

    w('src/Dockerfile', 'ARG NODE=18\nFROM --platform=linux/amd64 node:18-alpine AS build\nFROM debian:bookworm-slim\n'
                        'FROM build\nFROM node:${NODE}\nFROM node:latest\nARG NODE=99\n')
    w('src/compose.yaml', 'services:\n  web:\n    image: "docker.io/library/node:24.1"\n')
    w('src/.nvmrc', 'v18.19.0\n')
    w('src/node_modules/x/Dockerfile', 'FROM node:16\n')  # dependencies' own files are not the app's
    w('sbom.cdx.json', {'components': [
        {'purl': 'pkg:npm/next@14.2.3', 'properties': [{'name': 'syft:location:0:path', 'value': '/package-lock.json'}],
         'components': [{'purl': 'pkg:npm/next@15.0.1'}]}, {'name': 'no-purl'},
        {'purl': 'pkg:maven/org.springframework.boot/spring-boot@4.2.1?type=jar'},  # newest of short-lived cycles
        {'purl': 'pkg:maven/org.springframework.boot/spring-boot@3.5.0'}]})

    w('trivy.json', {'Results': [{'Target': 'package-lock.json', 'Vulnerabilities': [
        {'VulnerabilityID': 'CVE-2099-0001', 'PkgName': 'a', 'InstalledVersion': '1.0', 'FixedVersion': '1.1',
         'Severity': 'HIGH'},
        *({'VulnerabilityID': f'CVE-2099-001{i}', 'PkgName': 'c', 'InstalledVersion': '1.0', 'Title': 'same title',
           'Severity': 'LOW'} for i in (1, 2))]}]})
    w('grype.json', {'matches': [
        {'vulnerability': {'id': 'GHSA-aaaa', 'severity': 'Critical'}, 'relatedVulnerabilities': [{'id': 'CVE-2099-0001'}],
         'artifact': {'name': 'a', 'version': '1.0'}},
        {'vulnerability': {'id': 'GHSA-bbbb', 'severity': 'Low'}, 'artifact': {'name': 'b', 'version': '2.0'}}]})
    w('gitleaks.json', [{'File': f'{src}/app.js', 'StartLine': 3, 'RuleID': 'generic-api-key', 'Secret': 'REDACTED'}])
    w('trufflehog.jsonl', json.dumps({'DetectorName': 'AWS', 'Verified': False, 'Raw': 'SUPERSECRET',
                                      'SourceMetadata': {'Data': {'Filesystem': {'file': f'{src}/app.js', 'line': 3}}}}) + '\n')
    w('zap.json', {'site': [{'@host': 'x.test', '@port': '443', 'alerts': [
        {'pluginid': '10038', 'name': 'CSP Header Not Set', 'riskcode': '2', 'confidence': '3', 'cweid': '693',
         'instances': [{'uri': 'https://x.test/', 'method': 'GET'}], 'count': '1'}]}]})
    w('nuclei.jsonl', json.dumps({'template-id': 'missing-csp', 'type': 'http', 'matched-at': 'https://x.test/',
                                  'info': {'name': 'Missing CSP', 'severity': 'info',
                                           'classification': {'cwe-id': ['cwe-693']}}}) + '\n' +
      json.dumps({'template-id': 'sqli-error-based', 'type': 'http', 'matched-at': "https://x.test/s?q=1'",
                  'info': {'name': 'SQLi', 'severity': 'critical', 'tags': ['sqli', 'dast']}}) + '\n' +
      json.dumps({'template-id': 'bell', 'type': 'http', 'matched-at': 'https://x.test/',
                  'info': {'name': 'Bell\x07 alert\udcff\ufffe', 'severity': 'low'}}) + '\n')
    zap = json.load(open(os.path.join(d, 'zap.json')))
    zap['site'][0]['alerts'].append({'pluginid': '40018', 'name': 'ZAP SQLi', 'riskcode': '3', 'confidence': '2',
                                     'cweid': '89', 'instances': [{'uri': 'https://x.test/s?q=1', 'method': 'GET'}]})
    zap['site'][0]['alerts'].extend([
        {'pluginid': '90001', 'name': 'ZAP-only XSS', 'riskcode': '3', 'confidence': confidence, 'cweid': '79'}
        for confidence in ('1', '2', '1')])
    zap['site'][0]['alerts'].append({'pluginid': '90002', 'name': 'ZAP-only SSRF', 'riskcode': '3', 'confidence': '1',
                                     'cweid': '918'})
    zap['site'][0]['alerts'].append({'pluginid': '90003', 'name': 'ZAP Path Traversal', 'riskcode': '2', 'confidence': '1',
                                     'cweid': '22'})
    zap['site'].append({'@host': 'y.test', '@port': '443', 'alerts': [
        {'pluginid': '40018', 'name': 'ZAP SQL Injection', 'riskcode': '3', 'confidence': '1', 'cweid': '89'}]})
    w('zap.json', zap)
    w('wapiti.json', {'classifications': {
        'Path Traversal': {'desc': 'Traversal', 'sol': 'Validate paths', 'ref': {'CWE-22: Path Traversal': 'https://cwe.test/22'}},
        'SQL Injection': {'desc': 'SQLi', 'sol': 'Bind parameters', 'ref': {'CWE-89: SQL Injection': 'https://cwe.test/89'}}},
        'vulnerabilities': {
            'Path Traversal': [{'method': 'GET', 'url': 'https://x.test/file', 'parameter': 'file',
                                'info': 'Possible file disclosure', 'level': 4, 'heuristic': True}],
            'SQL Injection': [{'method': 'GET', 'url': 'https://y.test/s', 'parameter': 'q',
                               'info': 'SQL Injection', 'level': 4, 'heuristic': False}]}})
    w('semgrep.json', {'engine': 'opengrep', 'results': [
        {'check_id': 'java.lang.tainted-sql-string', 'path': f'{src}/A.java', 'line': 7, 'severity': 'ERROR',
         'cwe': ['CWE-89: SQL Injection'], 'references': []}]})
    w('testssl.json', [{'id': 'TLS1', 'ip': 'x.test/10.0.0.1', 'port': '443', 'severity': 'HIGH',
                        'finding': '=HYPERLINK("http://evil.test","x")'}])
    w('httpx.json', [{'url': 'https://x.test'}])
    w('meta.json', {'code_path': src, 'targets': ['https://x.test/'],
                    'versions': {'semgrep': 'opengrep 2.2.0 (rules: VAScope)'},
                    'tools': {**{t: {'status': 'success'} for t in ('trivy', 'syft', 'grype', 'semgrep', 'zap')},
                              'nmap': {'status': 'timeout'}}})
    path, rows = build(d)
    dep = [r for r in rows if r['asset'] == 'a@1.0']
    assert len(dep) == 1 and dep[0]['tools'] == {'trivy', 'grype'} and dep[0]['severity'] == 'Critical', dep
    assert len([r for r in rows if r['category'] == 'Dependency']) == 4
    sec = [r for r in rows if r['category'] == 'Secret']
    assert len(sec) == 1 and sec[0]['severity'] == 'High' and sec[0]['asset'] == 'app.js:3', sec
    csp = [r for r in rows if r['category'] == 'Web' and 'CWE-693' in r['cwe'] and 'zap' in r['tools']]
    assert csp[0]['asset'] == 'x.test:443' and csp[0]['seen'] == {'zap', 'nuclei'}, csp
    assert all(r['seen'] == {'zap', 'nuclei'} for r in rows if 'CWE-89' in r['cwe'] and r['asset'] == 'x.test:443'), \
        'SQLi tag did not corroborate'
    traversal = [r for r in rows if 'CWE-22' in r['cwe'] and r['category'] == 'Web']
    assert len(traversal) == 2 and all(r['seen'] == r['tools'] for r in traversal), traversal
    heuristic = next(r for r in traversal if r.get('heuristic'))
    assert heuristic['severity'] == 'Medium' and heuristic['seen'] == {'wapiti'}
    sql = [r for r in rows if r['asset'] == 'y.test:443']
    assert len(sql) == 2 and all(r['seen'] == {'zap', 'wapiti'} for r in sql), sql
    code = [r for r in rows if r['category'] == 'Code']
    assert len(code) == 1 and code[0]['asset'] == 'A.java:7' and code[0]['severity'] == 'High', code
    assert code[0]['title'] == 'tainted sql string (SQL Injection)', code[0]['title']
    from openpyxl import load_workbook
    ws = load_workbook(path)[FS]
    assert not [c.coordinate for row in ws.iter_rows() for c in row if c.data_type == 'f'], \
        'scanner text became a formula'
    confidence = {row[3].value: row[IDX['ความน่าเชื่อถือ'] - 1].value for row in ws.iter_rows(min_row=2)}
    assert 'Bell? alert??' in confidence, 'a control character, lone surrogate or U+FFFE in scanner text'
    assert confidence['ZAP-only XSS'] == 'สูง: ZAP มั่นใจระดับ Medium'
    assert confidence['ZAP-only SSRF'] == 'ต้องตรวจสอบ: พบโดยเครื่องมือเดียว'
    assert confidence['Possible Path Traversal (unconfirmed)'].startswith('ต่ำ:')
    assert confidence['ZAP Path Traversal'] == 'ต้องตรวจสอบ: พบโดยเครื่องมือเดียว'
    assert confidence['ZAP SQL Injection'] == 'สูง: พบโดย 2 เครื่องมือ'
    assert confidence['SQL Injection'] == 'สูง: พบโดย 2 เครื่องมือ'
    assert all(confidence[r['title']] == 'สูง: พบโดย 2 เครื่องมือ' for r in rows if len(r['seen']) == 2)
    summary = {row[0].value: row[-1].value for row in load_workbook(path)['สรุป'].iter_rows() if row[0].value}
    assert summary.get('opengrep', '').endswith('"*opengrep*")') and 'semgrep' not in summary, 'SAST engine row'
    formula = next(row[1].value for row in load_workbook(path)['สรุป'].iter_rows()
                   if row[0].value == 'ต้องให้คนตรวจสอบ (ไม่นับ Info)')
    assert f"+COUNTIFS('{FS}'!$P:$P,\"ต่ำ:*\",'{FS}'!$B:$B,\"<>Info\")" in formula
    zf = zipfile.ZipFile(path)
    assert b'SUPERSECRET' not in b''.join(zf.read(n) for n in zf.namelist()), 'raw secret leaked into report'

    eol = {r['asset']: r for r in rows if r['category'] == 'EOL'}
    assert set(eol) == {'Node.js 18', 'Next.js 14', 'Debian 12', 'Spring Boot 3.5'}, eol
    assert eol['Spring Boot 3.5']['fix'] == 'อัปเกรดเป็น Spring Boot 4.2 หรือใหม่กว่า'
    assert eol['Next.js 14']['fix'] == 'อัปเกรดเป็น Next.js 15 หรือใหม่กว่า'
    node = eol['Node.js 18']
    assert node['severity'] == 'High' and node['fix'] == 'อัปเกรดเป็น Node.js 24 หรือใหม่กว่า', node
    assert node['locs'] == {'.nvmrc', 'Dockerfile (node:18-alpine)', 'Dockerfile (node:18)'}, node['locs']
    assert eol['Next.js 14']['severity'] == 'Low' and 'extended support' in eol['Next.js 14']['description']
    assert eol['Next.js 14']['locs'] == {'/package-lock.json'} and eol['Debian 12']['severity'] == 'High'
    by = {r['title']: r['owasp'] for r in rows}
    assert by['tainted sql string (SQL Injection)'] == 'A05 Injection'
    assert by['CSP Header Not Set'] == 'A06 Insecure Design' and by['TLS: TLS1'] == 'A04 Cryptographic Failures'
    assert {r['owasp'] for r in rows if r['category'] in ('Dependency', 'EOL')} == {'A03 Software Supply Chain Failures'}
    assert {r['owasp'] for r in rows if r['category'] == 'Secret'} == {'A07 Authentication Failures'}
    summary = {row[0].value: row[1].value for row in load_workbook(path)['สรุป'].iter_rows() if row[0].value}
    assert summary['ข้อมูล EOL'] == 'endoflife.date 2099-01-01: เทียบรุ่นได้ 9 รายการ, เทียบรุ่นไม่ได้: Node.js', \
        summary['ข้อมูล EOL']  # node:${NODE} resolves from its ARG; node:latest is unknown; FROM build is a stage
    assert summary['A05 Injection'] == f"=COUNTIFS('{FS}'!$K:$K,\"*A05*\",'{FS}'!$B:$B,B$" + \
        str(next(r for r in load_workbook(path)['สรุป'].iter_rows() if r[0].value == 'หมวด')[0].row) + ')'

    # retest: the earlier report, edited by a reviewer, against this round
    from openpyxl import load_workbook as lw
    prev = os.path.join(d, 'previous.xlsx')
    wb = lw(path)
    ws = wb[FS]
    gone = ws.cell(2, IDX['เรื่อง']).value
    ws.delete_rows(2)
    for row in ws.iter_rows(min_row=2):
        if row[IDX['เรื่อง'] - 1].value == 'ZAP-only SSRF':
            row[IDX['สถานะ'] - 1].value = 'False positive'
        if row[IDX['CVE / Advisory'] - 1].value == 'CVE-2099-0012':
            row[IDX['สถานะ'] - 1].value = 'ยอมรับความเสี่ยง'
        if row[IDX['CVE / Advisory'] - 1].value == 'CVE-2099-0011':  # same title, another CVE last round
            row[IDX['CVE / Advisory'] - 1].value, row[IDX['สถานะ'] - 1].value = 'CVE-2099-0013', 'False positive'
    blank = [None] * len(COLS)
    for cat, title, asset, tools in (('Web', 'Old XSS', 'x.test:443', 'zap'), ('Web', 'Other host', 'z.test:443', 'zap'),
                                     ('Network', 'Port เปิดอยู่: 22/tcp', 'x.test:22', 'nmap'),
                                     ('Code', 'old bug', 'B.java:1', 'opengrep'),
                                     ('EOL', 'Node.js 16 old', 'Node.js 16', 'endoflife.date'),
                                     ('EOL', 'Next.js 13 old', 'Next.js 13', 'endoflife.date')):
        v = list(blank)
        for k, x in (('ระดับ', 'High'), ('ประเภท', cat), ('เรื่อง', title), ('Asset ที่พบ', asset),
                     ('เครื่องมือที่พบ', tools), ('สถานะ', 'ยืนยันแล้ว')):
            v[IDX[k] - 1] = x
        ws.append(v)
    wb.save(prev)
    path, rows = build(d, prev)
    diff = {r[3]: r[0] for r in lw(path)[CS].iter_rows(min_row=2, values_only=True)}
    assert diff[gone] == 'ใหม่' and diff['ZAP-only SSRF'] == 'ยังพบ', diff
    assert diff['Old XSS'] == 'แก้แล้ว' and diff['old bug'] == 'แก้แล้ว', diff
    assert diff['Other host'] == 'ไม่ได้ตรวจรอบนี้', 'host outside this round counted as fixed'
    assert diff['Port เปิดอยู่: 22/tcp'] == 'ไม่ได้ตรวจรอบนี้', 'tool that timed out counted as fixed'
    assert diff['Next.js 13 old'] == 'แก้แล้ว', diff
    assert diff['Node.js 16 old'] == 'ไม่ได้ตรวจรอบนี้', 'Node.js has an image of unknown version this round'
    assert next(r for r in rows if r['title'] == 'ZAP-only SSRF')['status'] == 'False positive'
    same = {min(r['cve']): r.get('status') for r in rows if r['title'] == 'c@1.0: same title'}
    assert same == {'CVE-2099-0011': None, 'CVE-2099-0012': 'ยอมรับความเสี่ยง'}, same
    assert all('status' not in r for r in rows if r['title'] not in ('ZAP-only SSRF', 'c@1.0: same title'))
    states = [r[0] for r in lw(path)[CS].iter_rows(min_row=2, values_only=True) if r[3] == 'c@1.0: same title']
    assert states == ['ยังพบ', 'ใหม่', 'แก้แล้ว'], states

    # the site did not answer this round: its earlier findings are not fixed
    w('httpx.json', [])
    path, rows = build(d, prev)
    assert next(r[0] for r in lw(path)[CS].iter_rows(min_row=2, values_only=True) if r[3] == 'Old XSS') == \
        'ไม่ได้ตรวจรอบนี้', 'a site that was down counted as fixed'
    w('httpx.json', [{'url': 'https://x.test'}])

    # an active round followed by a passive one proves nothing about active findings; nor does a round without the SBOM
    wb = lw(prev)
    next(r for r in wb['สรุป'].iter_rows() if r[0].value == MODE)[1].value = 'active / unauthenticated'
    wb.save(prev)
    os.remove(os.path.join(d, 'sbom.cdx.json'))
    path, rows = build(d, prev)
    diff = {r[3]: r[0] for r in lw(path)[CS].iter_rows(min_row=2, values_only=True)}
    assert diff['Old XSS'] == 'ไม่ได้ตรวจรอบนี้' and diff['old bug'] == 'แก้แล้ว', diff
    assert next(v for k, v in diff.items() if k.startswith('Next.js 14')) == 'ไม่ได้ตรวจรอบนี้', diff
    assert next(v for k, v in diff.items() if k.startswith('Node.js 18')) == 'ยังพบ', diff

    # nmap -Pn marks every host up: only a host with an open port counts as having answered
    t = tempfile.mkdtemp()
    with open(os.path.join(t, 'nmap.xml'), 'w') as fh:
        fh.write('<nmaprun><host><status state="up" reason="user-set"/><address addr="10.0.0.1"/></host>'
                 '<host><status state="up" reason="user-set"/><address addr="10.0.0.2"/>'
                 '<hostnames><hostname name="b.test"/></hostnames><ports><port portid="443">'
                 '<state state="open" reason="syn-ack"/></port></ports></host></nmaprun>')
    assert scanned(t) == (set(), {'10.0.0.2', 'b.test'}), scanned(t)

    # Dockerfile and version files are read only when regular and inside the tree; the rest is reported unread
    os.symlink('/dev/zero', os.path.join(src, 'Dockerfile.zero'))
    os.symlink(os.path.join(src, 'compose.yaml'), os.path.join(src, 'compose.link.yaml'))
    os.mkfifo(os.path.join(src, '.node-version'))
    w('src/compose.yml', '\n' * 200000 + 'image: node:16\n')
    w('src/Dockerfile.var', '# copy this as node\nARG TAG\nARG A=' + 'x' * 128 + '\nFROM ${BASE}\nFROM node\n'
                            'FROM node:${TAG}\nFROM node:${NODE:-20}\nARG LATE=16\nFROM node:${LATE}\n'
                            'FROM node:' + '$A' * 100000 + '\n')  # no stage node, no defaults, no blow-up
    t0, skipped = time.time(), []
    found = list(components(d, src, skipped))
    assert time.time() - t0 < 5, 'reading the scanned tree stalled'
    for x in ('.node-version', 'Dockerfile.zero', 'Dockerfile.var (${BASE})', 'Dockerfile.var (node:${TAG})',
              'Dockerfile.var (node:${NODE:-20})', 'Dockerfile.var (node:${LATE})'):
        assert x in skipped, (x, skipped)
    assert len(skipped) == 7 and any(x.startswith('Dockerfile.var (node:$A$A') for x in skipped), skipped
    assert any(where == 'Dockerfile.var (node)' and v == '' for _, v, where in found), found
    assert any(k == ['pkg:docker/library/node', 'name:node'] and v == '16' for k, v, _ in found), found
    assert any(where.startswith('compose.link.yaml') for _, _, where in found), 'a link inside the tree was not read'

    # a broken earlier file or end-of-life dataset is reported on the summary sheet; the report is still written
    w('not-a-report.xlsx', 'plain text')
    eol_data = lambda: {'result': [{'name': 'x', 'identifiers': [{'type': 'purl'}]}]}
    path, rows = build(d, os.path.join(d, 'not-a-report.xlsx'))
    summary = {row[0].value: row[1].value for row in lw(path)['สรุป'].iter_rows() if row[0].value}
    assert summary['รายงานรอบก่อน'].startswith('อ่านไม่ได้: not-a-report.xlsx'), summary['รายงานรอบก่อน']
    assert summary['ข้อมูล EOL'] == 'ตรวจไม่สำเร็จ (KeyError)', summary['ข้อมูล EOL']
    assert CS not in lw(path).sheetnames and len(rows) > 10
    print('selftest ok')


if __name__ == '__main__':
    args = sys.argv[1:]
    if args == ['--selftest']:
        selftest()
    elif len(args) == 1 or len(args) == 3 and args[1] == '--previous':
        path, rows = build(args[0], args[2] if len(args) == 3 else None)
        counts = {s: sum(r['severity'] == s for r in rows) for s in SEV}
        print(path, '|', len(rows), 'findings |', ', '.join(f'{k} {v}' for k, v in counts.items()))
    else:
        sys.exit(__doc__)
