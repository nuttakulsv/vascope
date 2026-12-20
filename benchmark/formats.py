#!/usr/bin/env python3
"""Read other scanners' exports into VAScope's finding model, so they can be scored and compared the same way.

    SARIF 2.1.0      CodeQL, Snyk Code, Checkmarx, Veracode, SonarQube, Semgrep Pro, Fortify ...
    Burp Suite XML   Burp Suite Pro: Target > Issues > Report issues > XML (base64 requests not needed)
    Nessus           .nessus (NessusClientData_v2) export from Nessus, Nessus Essentials or Tenable.io
    Snyk JSON        snyk test --json (Snyk Open Source)

The loaders call F.add / F.add_dep with the same keys and fields report.py uses, so a report.Findings works,
and so does any object with those two methods. Standard library only.
"""
import json
import re
import xml.etree.ElementTree as ET
from xml.parsers import expat
from urllib.parse import urlparse

CWE_RE = re.compile(r'CWE[-_/: ]?0*(\d+)', re.I)
SEVERITIES = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'moderate': 'Medium', 'low': 'Low',
              'information': 'Info', 'informational': 'Info', 'info': 'Info'}
MITRE_RE = re.compile(r'cwe\.mitre\.org/data/definitions/(\d+)', re.I)
# Last resort when an export carries no CWE: issue or rule names (Burp issue types, Contrast rule ids ...)
NAME_CWE = [(re.compile(rx, re.I), cwe) for rx, cwe in [
    (r'sql.?injection|\bsqli\b', 89), (r'(cmd|command).?inj', 78), (r'\bxss\b|cross.site.scripting', 79),
    (r'path.?traversal', 22), (r'ldap.?injection', 90), (r'xpath.?injection', 643),
    (r'\bxxe\b|xml.external.entit', 611), (r'open.?redirect|unvalidated.?redirect', 601), (r'httponly', 1004),
    (r'secure.flag|cookie.flags|insecure.cookie', 614), (r'(weak|insecure|predictable).?(random|rnd)', 330),
    (r'bad.?mac|weak.?hash', 328), (r'bad.?cipher|weak.?(cipher|crypto|encryption)', 327),
    (r'trust.?boundary', 501), (r'template.?injection', 1336), (r'code.?injection', 94)]]


def name_cwes(*names):
    return {f'CWE-{cwe}' for rx, cwe in NAME_CWE if any(rx.search(n or '') for n in names)}


def parse_xml(path):
    """ElementTree never fetches external entities, but expat before 2.4 (macOS's Python 3.9 ships 2.2.8) does not
    cap entity expansion. Exports need no entities (Burp's DOCTYPE only declares elements), so a first pass with
    expat itself, which decodes the file the same way ElementTree will, stops at the first declaration."""
    data = open(path, 'rb').read()

    def refuse(*_):
        raise ValueError(f'{path}: XML entity declarations are not accepted')
    check = expat.ParserCreate()
    check.EntityDeclHandler = check.UnparsedEntityDeclHandler = refuse
    check.Parse(data, True)
    return ET.fromstring(data)


def hostport(url):
    p = urlparse(url if '://' in url else '//' + url)
    port = p.port or {'https': 443, 'http': 80}.get(p.scheme)
    return f'{p.hostname}:{port}' if port else (p.hostname or url)


def cwes(*texts):
    return {f'CWE-{m}' for t in texts for m in CWE_RE.findall(str(t or ''))}


def property_cwes(node):
    """CWE ids anywhere in a SARIF property bag: tags like external/cwe/cwe-089, or keys such as cwe / cweId."""
    found = set()
    if isinstance(node, dict):
        for k, v in node.items():
            if 'cwe' in str(k).lower():
                found |= {f'CWE-{int(d)}' for d in re.findall(r'\d+', json.dumps(v))}
            found |= property_cwes(v)
    elif isinstance(node, list):
        for v in node:
            found |= property_cwes(v)
    elif isinstance(node, str):
        found |= cwes(node)
    return found


def load_sarif(F, path, root=None):
    tools = set()
    for run in json.load(open(path, encoding='utf-8-sig')).get('runs') or []:
        tool_info = run.get('tool') or {}
        driver = tool_info.get('driver') or {}
        tool = (driver.get('name') or 'sarif').lower()
        tools.add(tool)
        rules = {}
        for component in [driver, *(tool_info.get('extensions') or [])]:
            for rule in component.get('rules') or []:
                rules[rule.get('id')] = rule
        for res in run.get('results') or []:
            rule_id = res.get('ruleId') or (res.get('rule') or {}).get('id') or ''
            rule = rules.get(rule_id) or {}
            props = rule.get('properties') or {}
            title = ((rule.get('shortDescription') or {}).get('text') or rule.get('name') or rule_id)
            cwe = property_cwes(props) | property_cwes(res.get('properties') or {}) | \
                property_cwes([r.get('target', {}).get('id') for r in rule.get('relationships') or []]) | \
                {f'CWE-{n}' for n in MITRE_RE.findall(rule.get('helpUri') or '')}
            cwe = cwe or name_cwes(rule_id, rule.get('name'), title)
            loc = ((res.get('locations') or [{}])[0].get('physicalLocation') or {})
            uri = re.sub(r'^file://', '', (loc.get('artifactLocation') or {}).get('uri', ''))
            if root and uri.startswith(root):
                uri = uri[len(root):].lstrip('/')
            line = int((loc.get('region') or {}).get('startLine') or 0)
            score = props.get('security-severity')
            if score:
                s = float(score)
                severity = 'Critical' if s >= 9 else 'High' if s >= 7 else 'Medium' if s >= 4 else 'Low'
            else:
                severity = {'error': 'High', 'warning': 'Medium', 'note': 'Low'}.get(
                    res.get('level') or (rule.get('defaultConfiguration') or {}).get('level'), 'Info')
            F.add(('Code', uri, line, tuple(sorted(cwe)) or rule_id), tool, category='Code', title=title,
                  severity=severity, asset=f'{uri}:{line}', cwe=cwe, locs={f'{uri}:{line}'},
                  evidence=f'{tool}: {rule_id}', refs=[rule['helpUri']] if rule.get('helpUri') else [])
    return tools


def load_burp(F, path, root=None):
    for issue in parse_xml(path).iter('issue'):
        host, name = issue.findtext('host') or '', issue.findtext('name') or ''
        url = host.rstrip('/') + (issue.findtext('path') or '')
        cwe = cwes(issue.findtext('vulnerabilityClassifications')) or name_cwes(name)
        hp = hostport(host)
        F.add(('Web', hp, 'burp', issue.findtext('type') or name), 'burp', category='Web', title=name,
              severity=SEVERITIES.get((issue.findtext('severity') or '').lower(), 'Info'), asset=hp, cwe=cwe,
              locs={url}, evidence=f"{issue.findtext('confidence') or ''}: {url}")
    return {'burp'}


def load_nessus(F, path, root=None):
    for host in parse_xml(path).iter('ReportHost'):
        for item in host.iter('ReportItem'):
            level = int(item.get('severity') or 0)
            if not level:
                continue  # informational plugins are inventory (open port, OS, banner), not findings
            port, name = item.get('port') or '0', item.get('pluginName') or item.get('pluginID')
            hp = f"{host.get('name')}:{port}" if port != '0' else host.get('name')
            cves = {c.text.strip().upper() for c in item.findall('cve') if c.text}
            cwe = cwes(*[f'CWE-{c.text}' for c in item.findall('cwe') if c.text],
                       *[x.text for x in item.findall('xref') if x.text])
            family = item.get('pluginFamily') or ''
            category = 'TLS' if re.search(r'\b(SSL|TLS)\b', name) else \
                'Web' if family.startswith(('CGI abuses', 'Web Servers')) else 'Network'
            score = item.findtext('cvss3_base_score') or item.findtext('cvss_base_score')
            key = ('cve', hp, min(cves)) if cves else (category, hp, 'nessus', item.get('pluginID'))
            F.add(key, 'nessus', category=category, title=name, asset=hp, cve=cves, cwe=cwe, locs={hp},
                  severity=['Info', 'Low', 'Medium', 'High', 'Critical'][min(level, 4)],
                  cvss=float(score) if score else None, evidence=f"Nessus plugin {item.get('pluginID')}")
    return {'nessus'}


def load_snyk(F, path, root=None):
    data = json.load(open(path, encoding='utf-8-sig'))
    for project in data if isinstance(data, list) else [data]:
        for v in project.get('vulnerabilities') or []:
            ident = v.get('identifiers') or {}
            ids = {v['id'], *(ident.get('CVE') or []), *(ident.get('GHSA') or [])}
            F.add_dep('snyk', v['packageName'], v['version'], ids,
                      title=f"{v['packageName']}@{v['version']}: {v.get('title') or v['id']}",
                      severity=SEVERITIES.get(str(v.get('severity')).lower(), 'Info'), cwe=cwes(*ident.get('CWE') or []),
                      cvss=v.get('cvssScore'), evidence=f"snyk {v['id']}", locs={project.get('displayTargetFile') or ''})
    return {'snyk'}


def load(F, path, root=None):
    """Detect the format and load it; returns the tool names it added."""
    with open(path, 'rb') as f:
        head = f.read(2048).decode('utf-8', 'replace').lstrip('\ufeff \r\n\t')
    if head.startswith('<'):
        tag = parse_xml(path).tag
        if tag == 'NessusClientData_v2':
            return load_nessus(F, path, root)
        if tag == 'issues':
            return load_burp(F, path, root)
        raise ValueError(f'{path}: unknown XML export <{tag}>')
    data = json.load(open(path, encoding='utf-8-sig'))
    if isinstance(data, dict) and 'runs' in data:
        return load_sarif(F, path, root)
    if 'vulnerabilities' in (data[0] if isinstance(data, list) and data else data):
        return load_snyk(F, path, root)
    raise ValueError(f'{path}: unknown JSON export')


class Collector(dict):
    """Minimal F for scripts that only need the findings: key -> merged finding."""

    def add(self, key, tool, **f):
        old = self.setdefault(key, dict(f, tools=set(), cwe=set(), locs=set(), cve=set()))
        old['tools'].add(tool)
        for k in ('cwe', 'locs', 'cve'):
            old[k] |= set(f.get(k) or ())
        return old

    def add_dep(self, tool, pkg, ver, ids, **f):
        return self.add(('dep', pkg, ver, min(ids)), tool, category='Dependency', asset=f'{pkg}@{ver}', adv=ids,
                        cve={i for i in ids if i.startswith('CVE-')}, **f)


def selftest():
    import os
    import tempfile
    d = tempfile.mkdtemp()

    def write(name, text):
        p = os.path.join(d, name)
        open(p, 'w').write(text)
        return p
    sarif = write('c.sarif', json.dumps({'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': 'CodeQL', 'rules': [
            {'id': 'java/sql-injection', 'shortDescription': {'text': 'Query built from user-controlled sources'},
             'properties': {'tags': ['security', 'external/cwe/cwe-089'], 'security-severity': '8.8'}}]}},
        'results': [{'ruleId': 'java/sql-injection', 'level': 'error', 'locations': [{'physicalLocation': {
            'artifactLocation': {'uri': 'src/main/java/BenchmarkTest00008.java'}, 'region': {'startLine': 51}}}]}]}]}))
    checkmarx = write('x.sarif', json.dumps({'runs': [{'tool': {'driver': {'name': 'Checkmarx', 'rules': [
        {'id': '42', 'properties': {'cweId': 79}}]}}, 'results': [{'ruleId': '42', 'locations': []}]}]}))
    contrast = write('ct.sarif', json.dumps({'runs': [{'tool': {'driver': {'name': 'Contrast Scan'}}, 'results': [
        {'ruleId': 'cookie-flags-missing', 'locations': []}]}]}))  # no rules, no CWE: rule-id fallback
    mend = write('m.sarif', json.dumps({'runs': [{'tool': {'driver': {'name': 'Mend', 'rules': [
        {'id': 'java-weak-rnd', 'helpUri': 'https://cwe.mitre.org/data/definitions/338.html'}]}},
        'results': [{'ruleId': 'java-weak-rnd', 'locations': []}]}]}))
    burp = write('b.xml', '<?xml version="1.0"?><!DOCTYPE issues [<!ELEMENT issues (issue*)>]>'
                 '<issues burpVersion="2026.1"><issue><type>1049088</type>'
                 '<name>SQL injection</name><host ip="127.0.0.1">https://localhost:8443</host>'
                 '<path>/benchmark/sqli-00/BenchmarkTest00008</path><severity>High</severity>'
                 '<confidence>Firm</confidence></issue><issue><type>5245344</type><name>Frameable response</name>'
                 '<host>https://localhost:8443</host><path>/</path><severity>Information</severity>'
                 '<vulnerabilityClassifications><![CDATA[<li>CWE-1021: Improper Restriction</li>]]>'
                 '</vulnerabilityClassifications></issue></issues>')
    nessus = write('n.nessus', '<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.5">'
                   '<ReportItem port="443" severity="3" pluginID="1" pluginName="Apache 2.4.x &lt; 2.4.60" '
                   'pluginFamily="Web Servers"><cve>CVE-2024-38476</cve><cvss3_base_score>9.8</cvss3_base_score>'
                   '</ReportItem><ReportItem port="443" severity="2" pluginID="2" pluginName="SSL Certificate '
                   'Cannot Be Trusted" pluginFamily="General"/><ReportItem port="0" severity="0" pluginID="3" '
                   'pluginName="OS Identification" pluginFamily="General"/></ReportHost></Report>'
                   '</NessusClientData_v2>')
    snyk = write('s.json', json.dumps({'vulnerabilities': [{'id': 'SNYK-JS-JSONWEBTOKEN-1', 'packageName':
        'jsonwebtoken', 'version': '0.4.0', 'severity': 'high', 'identifiers': {'CVE': ['CVE-2015-9235'],
                                                                                'CWE': ['CWE-20']}}]}))
    F = Collector()
    assert load(F, sarif) == {'codeql'} and load(F, checkmarx) == {'checkmarx'}
    assert load(F, burp) == {'burp'} and load(F, nessus) == {'nessus'} and load(F, snyk) == {'snyk'}
    code = [f for f in F.values() if 'codeql' in f['tools']][0]
    assert code['cwe'] == {'CWE-89'} and code['severity'] == 'High' and code['asset'].endswith('00008.java:51')
    assert [f['cwe'] for f in F.values() if 'checkmarx' in f['tools']] == [{'CWE-79'}]
    load(F, contrast), load(F, mend)
    assert [f['cwe'] for f in F.values() if f['tools'] & {'contrast scan', 'mend'}] == [{'CWE-614'}, {'CWE-338'}]
    web = {f['title']: f for f in F.values() if 'burp' in f['tools']}
    assert web['SQL injection']['cwe'] == {'CWE-89'} and web['SQL injection']['asset'] == 'localhost:8443'
    assert web['Frameable response']['cwe'] == {'CWE-1021'} and web['Frameable response']['severity'] == 'Info'
    net = {f['title']: f for f in F.values() if 'nessus' in f['tools']}
    assert set(net) == {'Apache 2.4.x < 2.4.60', 'SSL Certificate Cannot Be Trusted'}  # info plugin skipped
    assert net['Apache 2.4.x < 2.4.60']['cve'] == {'CVE-2024-38476'} and net['SSL Certificate Cannot Be Trusted'][
        'category'] == 'TLS'
    bomb = '<!DOCTYPE issues [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><issues>&b;</issues>'
    hidden = '<!DOCTYPE issues [<!-- <b --><!ENTITY a "aaaa">]><issues>&a;</issues>'  # '<b' before the entity
    for name, text, encoding in [('bomb.xml', bomb, 'utf-8'), ('hidden.xml', hidden, 'utf-8'),
                                 ('utf16.xml', bomb, 'utf-16')]:
        p = os.path.join(d, name)
        open(p, 'w', encoding=encoding).write(text)
        try:
            load(F, p)
            raise AssertionError(f'entity declaration accepted: {name}')
        except ValueError:
            pass
    dep = [f for f in F.values() if 'snyk' in f['tools']][0]
    assert dep['asset'] == 'jsonwebtoken@0.4.0' and dep['cve'] == {'CVE-2015-9235'}
    print('selftest ok')


if __name__ == '__main__':
    selftest()
