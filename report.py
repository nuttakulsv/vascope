#!/usr/bin/env python3
"""รวมผลจากเครื่องมือสแกนใน <out_dir> แล้วออกรายงาน <out_dir>/report.xlsx

    .venv/bin/python report.py <out_dir>
    .venv/bin/python report.py --selftest

อ่านไฟล์ที่มีอยู่ใน out_dir ได้แก่ trivy.json, grype.json, nuclei.jsonl, zap.json, wapiti.json, gitleaks.json,
trufflehog.jsonl, testssl.json, nmap.xml, semgrep.json และ meta.json (targets, code_path, started, finished, versions)
โดย semgrep.json อาจเป็นผลจาก opengrep หรือ Semgrep CE
"""
import gzip, html, json, os, re, sys, tempfile, time, urllib.request, zipfile
import xml.etree.ElementTree as ET
from datetime import datetime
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
CATS = ['Web', 'Network', 'Dependency', 'Code', 'Secret', 'TLS', 'Config']
# nuclei DAST templates often carry tags but no CWE; without one they cannot corroborate ZAP's CWE
TAG_CWE = {'sqli': 'CWE-89', 'xss': 'CWE-79', 'ssrf': 'CWE-918', 'lfi': 'CWE-22', 'ssti': 'CWE-1336',
           'redirect': 'CWE-601', 'xxe': 'CWE-611', 'crlf': 'CWE-93', 'cmdi': 'CWE-78'}
FEEDS = {'epss.csv.gz': 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',
         'kev.json': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'}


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
    return sorted(F.values(), key=lambda f: (not f['kev'], SEV.index(f['severity']), -(f['epss'] or 0),
                                             -len(f['seen']), -(f.get('cvss') or 0)))


# ---------- Excel ----------

FONT = 'Arial'
FS = 'รายการช่องโหว่'
SEV_STYLE = {'Critical': ('C00000', 'FFFFFF'), 'High': ('E26B0A', 'FFFFFF'), 'Medium': ('FFC000', '000000'),
             'Low': ('9BC2E6', '000000'), 'Info': ('D9D9D9', '000000')}
COLS = [('ลำดับ', 7), ('ระดับ', 10), ('ประเภท', 12), ('เรื่อง', 42), ('Asset ที่พบ', 28), ('รายละเอียด', 60),
        ('หลักฐาน', 50), ('วิธีแก้', 50), ('CVE / Advisory', 20), ('CWE', 11), ('CVSS', 7), ('EPSS', 8),
        ('CISA KEV', 9), ('เครื่องมือที่พบ', 16), ('ความน่าเชื่อถือ', 26), ('สถานะ', 16), ('อ้างอิง', 45)]
STATUS = ['ยังไม่ยืนยัน', 'ยืนยันแล้ว', 'False positive', 'แก้แล้ว', 'ยอมรับความเสี่ยง']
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
    ('ข้อจำกัด', 'VA ไม่ใช่ pentest / ผลถูกต้อง ณ วันที่สแกนเท่านั้น / ข้อ High และ Critical ต้องยืนยันโดยคนก่อนส่งรายงาน'),
]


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


def write_xlsx(path, rows, meta, info, tools):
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
                cut(ev, 600), cut(f.get('fix'), 600), ', '.join((sorted(f['cve']) or sorted(f['adv']))[:5]),
                ', '.join(sorted(f['cwe'])[:3]), f.get('cvss'), f['epss'], 'ใช่' if f['kev'] else '',
                ', '.join(sorted(f['tools'])),
                confidence,
                STATUS[0], '\n'.join([r for r in f.get('refs') or [] if r][:3])]
        for c, v in enumerate(vals, 1):
            literal(style(ws.cell(n + 1, c, v)))
        fill, color = SEV_STYLE[f['severity']]
        style(ws.cell(n + 1, 2), bold=True, fill=fill, color=color)
        ws.cell(n + 1, 11).number_format = '0.0'
        ws.cell(n + 1, 12).number_format = '0.0%'
    last = len(rows) + 1
    ws.freeze_panes = 'E2'
    ws.auto_filter.ref = f'A1:{get_column_letter(len(COLS))}{last}'
    dv = DataValidation(type='list', formula1='"' + ','.join(STATUS) + '"', allow_blank=True)
    dv.add(f'P2:P{max(last, 2)}')
    ws.add_data_validation(dv)

    ss.column_dimensions['A'].width = 46
    for c in range(2, len(CATS) + 3):
        ss.column_dimensions[get_column_letter(c)].width = 13
    wide = len(CATS) + 2  # last column of the count table: merged text cells stretch to it

    def line(r, label, value, bold=False):
        style(ss.cell(r, 1, label), bold=True)
        style(ss.cell(r, 2, value), bold=bold)
        ss.merge_cells(start_row=r, start_column=2, end_row=r, end_column=wide)

    style(ss.cell(1, 1, 'รายงานผลการประเมินช่องโหว่ (Vulnerability Assessment)'), bold=True, size=14, wrap=False)
    r = 3
    for label, value in [('เป้าหมาย', ', '.join(meta.get('targets', [])) or '-'),
                         ('อ้างอิงการอนุญาต', meta.get('auth_ref') or '-'),
                         ('Source code', meta.get('code_path') or '-'),
                         ('ช่วงเวลาสแกน', f"{meta.get('started', '-')} ถึง {meta.get('finished', '-')}"),
                         ('วันที่ออกรายงาน', datetime.now().strftime('%Y-%m-%d %H:%M')),
                         ('ข้อมูล EPSS', info.get('epss', 'ไม่ได้ดึงข้อมูล')),
                         ('ข้อมูล CISA KEV', info.get('kev', 'ไม่ได้ดึงข้อมูล'))]:
        line(r, label, value)
        literal(ss.cell(r, 2))
        r += 1

    r += 1
    style(ss.cell(r, 1, 'จำนวนช่องโหว่ แยกตามระดับและประเภท'), bold=True)
    head = r + 1
    header(ss, head, ['ระดับ', *CATS, 'รวม'])
    rng = lambda col: f"'{FS}'!${col}:${col}"
    for i, s in enumerate(SEV, 1):
        r = head + i
        fill, color = SEV_STYLE[s]
        style(ss.cell(r, 1, s), bold=True, fill=fill, color=color)
        for c in range(2, len(CATS) + 2):
            style(ss.cell(r, c, f'=COUNTIFS({rng("B")},$A{r},{rng("C")},{get_column_letter(c)}${head})'))
        style(ss.cell(r, wide, f'=SUM(B{r}:{get_column_letter(wide - 1)}{r})'), bold=True)
    r += 1
    style(ss.cell(r, 1, 'รวม'), bold=True)
    for c in range(2, wide + 1):
        L = get_column_letter(c)
        style(ss.cell(r, c, f'=SUM({L}{head + 1}:{L}{r - 1})'), bold=True)

    r += 2
    line(r, 'ต้องให้คนตรวจสอบ (ไม่นับ Info)',
         f'=COUNTIFS({rng("O")},"ต้องตรวจสอบ*",{rng("B")},"<>Info")'
         f'+COUNTIFS({rng("O")},"ต่ำ:*",{rng("B")},"<>Info")', bold=True)
    line(r + 1, 'อยู่ใน CISA KEV (กำลังถูกโจมตีจริง)', f'=COUNTIF({rng("M")},"ใช่")', bold=True)

    r += 3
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
        style(ss.cell(r, 1, label))
        style(ss.cell(r, 2, version))
        ss.merge_cells(start_row=r, start_column=2, end_row=r, end_column=wide - 2)
        bad = status not in ('success', 'imported', 'skipped')
        style(ss.cell(r, wide - 1, status), bold=bad, fill='F4B084' if bad else None)
        style(ss.cell(r, wide, f'=COUNTIF({rng("N")},"*{label}*")'))

    r += 2
    style(ss.cell(r, 1, 'คำอธิบาย'), bold=True)
    for label, text in LEGEND:
        r += 1
        line(r, label, text)
        if label in SEV_STYLE:
            fill, color = SEV_STYLE[label]
            style(ss.cell(r, 1), bold=True, fill=fill, color=color)
    wb.save(path)


def build(out):
    mp = os.path.join(out, 'meta.json')
    meta = json.load(open(mp)) if os.path.exists(mp) else {}
    F, tools = Findings(), []
    for name, fn in LOADERS:
        p = os.path.join(out, name)
        if os.path.exists(p) and os.path.getsize(p):
            fn(F, p, meta.get('code_path'))
            tools.append(name.split('.')[0])
    epss, kev, info = load_feeds({c for f in F.values() for c in f['cve']})
    rows = finalize(F, epss, kev)
    path = os.path.join(out, 'report.xlsx')
    write_xlsx(path, rows, meta, info, tools)
    return path, rows


def selftest():
    global load_feeds
    load_feeds = lambda cves: ({}, set(), {})
    d = tempfile.mkdtemp()

    def w(name, obj):
        with open(os.path.join(d, name), 'w') as fh:
            fh.write(obj if isinstance(obj, str) else json.dumps(obj))

    w('trivy.json', {'Results': [{'Target': 'package-lock.json', 'Vulnerabilities': [
        {'VulnerabilityID': 'CVE-2099-0001', 'PkgName': 'a', 'InstalledVersion': '1.0', 'FixedVersion': '1.1',
         'Severity': 'HIGH'}]}]})
    w('grype.json', {'matches': [
        {'vulnerability': {'id': 'GHSA-aaaa', 'severity': 'Critical'}, 'relatedVulnerabilities': [{'id': 'CVE-2099-0001'}],
         'artifact': {'name': 'a', 'version': '1.0'}},
        {'vulnerability': {'id': 'GHSA-bbbb', 'severity': 'Low'}, 'artifact': {'name': 'b', 'version': '2.0'}}]})
    w('gitleaks.json', [{'File': '/src/app.js', 'StartLine': 3, 'RuleID': 'generic-api-key', 'Secret': 'REDACTED'}])
    w('trufflehog.jsonl', json.dumps({'DetectorName': 'AWS', 'Verified': False, 'Raw': 'SUPERSECRET',
                                      'SourceMetadata': {'Data': {'Filesystem': {'file': '/src/app.js', 'line': 3}}}}) + '\n')
    w('zap.json', {'site': [{'@host': 'x.test', '@port': '443', 'alerts': [
        {'pluginid': '10038', 'name': 'CSP Header Not Set', 'riskcode': '2', 'confidence': '3', 'cweid': '693',
         'instances': [{'uri': 'https://x.test/', 'method': 'GET'}], 'count': '1'}]}]})
    w('nuclei.jsonl', json.dumps({'template-id': 'missing-csp', 'type': 'http', 'matched-at': 'https://x.test/',
                                  'info': {'name': 'Missing CSP', 'severity': 'info',
                                           'classification': {'cwe-id': ['cwe-693']}}}) + '\n' +
      json.dumps({'template-id': 'sqli-error-based', 'type': 'http', 'matched-at': "https://x.test/s?q=1'",
                  'info': {'name': 'SQLi', 'severity': 'critical', 'tags': ['sqli', 'dast']}}) + '\n')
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
        {'check_id': 'java.lang.tainted-sql-string', 'path': '/src/A.java', 'line': 7, 'severity': 'ERROR',
         'cwe': ['CWE-89: SQL Injection'], 'references': []}]})
    w('testssl.json', [{'id': 'TLS1', 'ip': 'x.test/10.0.0.1', 'port': '443', 'severity': 'HIGH',
                        'finding': '=HYPERLINK("http://evil.test","x")'}])
    w('meta.json', {'code_path': '/src', 'versions': {'semgrep': 'opengrep 2.2.0 (rules: VAScope)'},
                    'tools': {'semgrep': {'status': 'success'}}})
    path, rows = build(d)
    dep = [r for r in rows if r['asset'] == 'a@1.0']
    assert len(dep) == 1 and dep[0]['tools'] == {'trivy', 'grype'} and dep[0]['severity'] == 'Critical', dep
    assert len([r for r in rows if r['category'] == 'Dependency']) == 2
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
    confidence = {row[3].value: row[14].value for row in ws.iter_rows(min_row=2)}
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
    assert f"+COUNTIFS('{FS}'!$O:$O,\"ต่ำ:*\",'{FS}'!$B:$B,\"<>Info\")" in formula
    zf = zipfile.ZipFile(path)
    assert b'SUPERSECRET' not in b''.join(zf.read(n) for n in zf.namelist()), 'raw secret leaked into report'
    print('selftest ok')


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        selftest()
    elif len(sys.argv) == 2:
        path, rows = build(sys.argv[1])
        counts = {s: sum(r['severity'] == s for r in rows) for s in SEV}
        print(path, '|', len(rows), 'findings |', ', '.join(f'{k} {v}' for k, v in counts.items()))
    else:
        sys.exit(__doc__)
