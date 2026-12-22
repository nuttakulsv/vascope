#!/usr/bin/env python3
"""Turn tool output into OWASP Benchmark scorecard CSVs that owasp_score.py can score.

    python3 owasp_results.py expectedresults-1.2.csv semgrep.json  > semgrep.csv
    python3 owasp_results.py expectedresults-1.2.csv spotbugs.xml  > findsecbugs.csv
    python3 owasp_results.py expectedresults-1.2.csv zap.json      > zap.csv
    python3 owasp_results.py expectedresults-1.2.csv out/<run>/semgrep.json   (VAScope's sanitized output)
    python3 owasp_results.py expectedresults-1.2.csv a.json b.xml  > combined.csv   (any tool counts)
    python3 owasp_results.py expectedresults-1.2.csv codeql.sarif  > codeql.csv     (any SARIF: Snyk Code, Checkmarx ...)
    python3 owasp_results.py expectedresults-1.2.csv burp.xml      > burp.csv       (Burp Suite XML export)

A test counts as identified when a finding sits in that test (its source file, class or URL) and carries a
CWE equivalent to the test's CWE. The equivalence sets below follow the CWE hierarchy; they are written down
so a score can be checked, not tuned.
"""
import csv
import json
import re
import sys

import formats

EQUIV = {22: {22, 23, 36, 73}, 78: {77, 78}, 79: {79, 80}, 89: {89, 564, 943}, 90: {90}, 327: {326, 327, 696},
         328: {328, 759, 916}, 330: {330, 338}, 501: {501}, 614: {614}, 643: {643}}
TEST = re.compile(r'BenchmarkTest(\d{5})')
# Some Nuclei DAST templates omit CWE IDs. Use the same tag-to-CWE mapping as report.py when IDs are missing.
TAG_CWE = {'sqli': 89, 'xss': 79, 'ssrf': 918, 'lfi': 22, 'ssti': 1336, 'redirect': 601, 'xxe': 611, 'crlf': 93,
           'cmdi': 78}


def cwes(values):
    return {int(m) for v in values for m in re.findall(r'CWE-?(\d+)', str(v), re.I)} | \
           {int(v) for v in values if str(v).isdigit()}


def semgrep(data):
    """semgrep JSON, or VAScope's sanitized semgrep.json (cwe at top level); a "class" field is used if no path"""
    for r in data.get('results', []):
        c = r.get('cwe') or r.get('extra', {}).get('metadata', {}).get('cwe')
        yield r.get('path') or r.get('class', ''), cwes(c if isinstance(c, list) else [c])


def zap(data):
    for site in data.get('site', []):
        for a in site.get('alerts', []):
            if a.get('confidence') == '0':
                continue
            for i in a.get('instances', []):
                yield i.get('uri', ''), cwes([a.get('cweid')])


def wapiti(data):
    """Wapiti JSON, raw or sanitized by VAScope."""
    for name, items in data['vulnerabilities'].items():
        cwe = cwes(data['classifications'].get(name, {}).get('ref') or {})
        for i in items:
            yield i.get('url') or i.get('path', ''), {643} if i.get('info', '').startswith('XPath Injection') else cwe


def nuclei(lines):
    for line in lines:
        if line.strip():
            e = json.loads(line)
            info = e.get('info') or {}
            yield e.get('matched-at', ''), cwes((info.get('classification') or {}).get('cwe-id') or []) or \
                {TAG_CWE[t] for t in info.get('tags') or [] if t in TAG_CWE}


def spotbugs(root):
    pattern_cwe = {p.get('type'): p.get('cweid') for p in root.iter('BugPattern')}
    for bug in root.iter('BugInstance'):
        cls = bug.find('Class')
        yield (cls.get('classname') if cls is not None else ''), cwes([bug.get('cweid') or pattern_cwe.get(bug.get('type'))])


def exported(path):
    """Burp XML, SARIF and the other formats in formats.py"""
    found = formats.Collector()
    formats.load(found, path)
    for f in found.values():
        for where in f['locs']:
            yield where, {int(c.split('-')[1]) for c in f['cwe']}


def read(path):
    text = formats.decode_export(open(path, 'rb').read())
    if text.lstrip('\ufeff \r\n\t').startswith('<'):
        root = formats.parse_xml(path)  # refuses entity declarations
        return spotbugs(root) if root.tag == 'BugCollection' else exported(path)
    if path.endswith('.jsonl'):
        return nuclei(text.splitlines())
    data = json.loads(text.lstrip('\ufeff'))
    if 'classifications' in data and 'vulnerabilities' in data:
        return wapiti(data)
    return zap(data) if 'site' in data else exported(path) if 'runs' in data else semgrep(data)


def identified(paths):
    hits = {}
    for path in paths:
        for where, found in read(path):
            m = TEST.search(where)
            if m and found:
                hits.setdefault(f'BenchmarkTest{m.group(1)}', set()).update(found)
    return hits


def main(expected, paths, out=sys.stdout):
    hits = identified(paths)
    out.write('# test name, category, CWE, real vulnerability, identified by tool, pass/fail\n')
    for r in csv.reader(open(expected)):
        if not r or r[0].startswith('#'):
            continue
        test, cat, real, cwe = r[0], r[1], r[2] == 'true', int(r[3])
        ident = bool(hits.get(test, set()) & EQUIV.get(cwe, {cwe}))
        out.write(f'{test}, {cat}, {cwe}, {str(real).lower()}, {str(ident).lower()}, '
                  f'{"pass" if ident == real else "fail"}\n')


def selftest():
    import io
    import os
    import tempfile
    d = tempfile.mkdtemp()
    exp = os.path.join(d, 'e.csv')
    open(exp, 'w').write('# h\nBenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\n'
                         'BenchmarkTest00003,hash,true,328\nBenchmarkTest00004,securecookie,true,614\n')
    sg = os.path.join(d, 's.json')
    json.dump({'results': [
        {'path': 'src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java',
         'extra': {'metadata': {'cwe': ['CWE-89: SQL Injection']}}},
        {'path': 'x/BenchmarkTest00003.java', 'extra': {'metadata': {'cwe': 'CWE-327: Broken Crypto'}}}]},
        open(sg, 'w'))
    z = os.path.join(d, 'z.json')
    json.dump({'site': [{'alerts': [{'cweid': '89', 'confidence': '2', 'instances': [
        {'uri': 'https://localhost:8443/benchmark/sqli-00/BenchmarkTest00002'}]}]}]}, open(z, 'w'))
    nj = os.path.join(d, 'n.jsonl')
    open(nj, 'w').write(json.dumps({'matched-at': 'https://h/benchmark/sqli-00/BenchmarkTest00001?x=1',
                                    'info': {'tags': ['sqli', 'dast']}}) + '\n')
    assert dict(identified([nj])) == {'BenchmarkTest00001': {89}}
    wp = os.path.join(d, 'wapiti.json')
    json.dump({'classifications': {'SQL Injection': {'ref': {'CWE-89: SQL Injection': 'https://cwe.test/89'}},
                                   'XPath Injection': {'ref': {'CWE-643: XPath Injection': 'https://cwe.test/643'}}},
               'vulnerabilities': {'SQL Injection': [{'path': '/BenchmarkTest00001', 'info': 'SQL Injection'},
                                                     {'path': '/BenchmarkTest00002', 'info': 'XPath Injection via q'}],
                                   'XPath Injection': [{'url': 'https://h/BenchmarkTest00003', 'heuristic': False}]}},
              open(wp, 'w'))
    assert dict(identified([wp])) == {'BenchmarkTest00001': {89}, 'BenchmarkTest00002': {643}, 'BenchmarkTest00003': {643}}
    sarif = os.path.join(d, 'c.sarif')
    json.dump({'runs': [{'tool': {'driver': {'name': 'CodeQL', 'rules': [
        {'id': 'java/weak-cryptographic-algorithm', 'properties': {'tags': ['external/cwe/cwe-327']}}]}},
        'results': [{'ruleId': 'java/weak-cryptographic-algorithm', 'locations': [{'physicalLocation': {
            'artifactLocation': {'uri': 'src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00003.java'},
            'region': {'startLine': 9}}}]}]}]}, open(sarif, 'w'))
    burp = os.path.join(d, 'b.xml')
    open(burp, 'w', encoding='utf-16').write('<issues><issue><name>SQL injection</name><host>https://localhost:8443</host>'
                          '<path>/benchmark/sqli-00/BenchmarkTest00001</path><severity>High</severity></issue></issues>')
    assert dict(identified([sarif, burp])) == {'BenchmarkTest00003': {327}, 'BenchmarkTest00001': {89}}
    vs = os.path.join(d, 'v.json')
    json.dump({'results': [{'class': 'org.owasp.benchmark.testcode.BenchmarkTest00003', 'cwe': '328'},
                          {'class': 'org.owasp.benchmark.testcode.BenchmarkTest00004', 'cwe': '1004'}]}, open(vs, 'w'))
    buf = io.StringIO()
    main(exp, [vs], buf)
    assert buf.getvalue().splitlines()[3].split(', ')[4] == 'true'
    assert buf.getvalue().splitlines()[4].split(', ')[4] == 'false'  # HttpOnly does not identify missing Secure
    buf = io.StringIO()
    main(exp, [sg, z], buf)
    rows = [l.split(', ') for l in buf.getvalue().splitlines()[1:]]
    assert [r[4] for r in rows] == ['true', 'true', 'false', 'false'], rows  # 327 is not a hash finding
    print('selftest ok')


if __name__ == '__main__':
    selftest() if sys.argv[1:] == ['--selftest'] else main(sys.argv[1], sys.argv[2:])
