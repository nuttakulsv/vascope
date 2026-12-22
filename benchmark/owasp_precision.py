#!/usr/bin/env python3
"""Measure test-level agreement and high-severity alert precision on OWASP Benchmark.

    python3 owasp_precision.py expectedresults-1.2.csv zap.json nuclei.jsonl [wapiti.json]
    python3 owasp_precision.py --selftest
"""
import csv
import json
import sys
from collections import defaultdict

from formats import decode_export
from owasp_results import EQUIV, TEST, cwes, nuclei, wapiti, zap
from owasp_subset import DAST


def test_name(where):
    m = TEST.search(where)
    return m.group(0) if m else None


def flagged(findings, tests):
    hits = set()
    for where, found in findings:
        test = test_name(where)
        if test in tests:
            cat, _, family = tests[test]
            if cat in DAST and found & family:
                hits.add(test)
    return hits


def add_alert(groups, group, where, found, tests):
    test = test_name(where)
    if test in tests:
        _, real, family = tests[test]
        groups[group].append(real and bool(found & family))


def row(label, verdicts, out):
    total, true = len(verdicts), sum(verdicts)
    precision = f'{true / total:.1%}' if total else 'n/a'
    print(f'{label}\t{total}\t{true}\t{precision}', file=out)


def main(expected, zap_path, nuclei_path, wapiti_path=None, out=sys.stdout):
    with open(expected) as f:
        tests = {}
        for r in csv.reader(f):
            if r and not r[0].startswith('#'):
                test, cat, real, cwe = r[0], r[1], r[2] == 'true', int(r[3])
                tests[test] = (cat, real, EQUIV.get(cwe, {cwe}))
    with open(zap_path, 'rb') as f:
        data = json.loads(decode_export(f.read()))
    with open(nuclei_path, 'rb') as f:
        lines = [line for line in decode_export(f.read()).splitlines() if line.strip()]

    z, n = flagged(zap(data), tests), flagged(nuclei(lines), tests)
    print('Test level (DAST categories)\nGroup\tFlagged\tReal\tPrecision', file=out)
    for label, group in [('both', z & n), ('ZAP only', z - n), ('Nuclei only', n - z), ('any', z | n)]:
        row(label, [tests[t][1] for t in group], out)

    zap_groups, nuclei_groups = defaultdict(list), defaultdict(list)
    for site in data.get('site', []):
        for a in site.get('alerts', []):
            if a.get('riskcode') == '3':
                found = cwes([a.get('cweid')])
                for i in a.get('instances', []):
                    add_alert(zap_groups, a.get('confidence'), i.get('uri', ''), found, tests)
    for line, (where, found) in zip(lines, nuclei(lines)):
        e = json.loads(line)
        if (e.get('info') or {}).get('severity') in ('high', 'critical'):
            add_alert(nuclei_groups, e['template-id'], where, found, tests)

    print('\nAlert level (high severity)\nGroup\tAlerts\tTrue\tPrecision', file=out)
    if zap_groups['0']:
        row('ZAP False positive', zap_groups['0'], out)
    for code, label in [('1', 'Low'), ('2', 'Medium'), ('3', 'High'), ('4', 'Confirmed')]:
        row('ZAP ' + label, zap_groups[code], out)
    row('ZAP Medium or higher', zap_groups['2'] + zap_groups['3'] + zap_groups['4'], out)
    for template, verdicts in sorted(nuclei_groups.items()):
        row('Nuclei ' + template, verdicts, out)
    if wapiti_path:  # every Wapiti alert, by class; heuristic ones are what the report marks low confidence
        with open(wapiti_path, 'rb') as f:
            w = json.loads(decode_export(f.read()))
        wapiti_groups = defaultdict(list)
        for name, items in w['vulnerabilities'].items():
            for item, (where, found) in zip(items, wapiti({'classifications': w['classifications'],
                                                            'vulnerabilities': {name: items}})):
                kind = 'heuristic' if item.get('heuristic') else 'confirmed'
                add_alert(wapiti_groups, f'Wapiti {name} ({kind})', where, found, tests)
        for group, verdicts in sorted(wapiti_groups.items()):
            row(group, verdicts, out)


def selftest():
    import io
    import tempfile
    from pathlib import Path

    def url(n):
        return f'https://h/BenchmarkTest{n:05d}'

    with tempfile.TemporaryDirectory() as d:
        exp, z, n = (Path(d) / name for name in ('e.csv', 'z.json', 'n.jsonl'))
        exp.write_text('# header\nBenchmarkTest00001,sqli,true,89\nBenchmarkTest00002,sqli,false,89\n'
                       'BenchmarkTest00003,xss,true,79\nBenchmarkTest00004,hash,true,328\n')
        alerts = [{'riskcode': risk, 'confidence': conf, 'cweid': cwe, 'instances': [{'uri': url(i)} for i in ids]}
                  for risk, conf, cwe, ids in [('3', '1', '564', [1, 1, 3, 5]), ('3', '2', '328', [4, 2]),
                                              ('3', '3', '89', [1]), ('3', '4', '79', [1]),
                                              ('2', '4', '89', [2]), ('3', '0', '79', [3])]]
        z.write_text(json.dumps({'site': [{'alerts': alerts}]}))
        entries = [('sql', 1, {'severity': 'high', 'tags': ['sqli']}),
                   ('sql', 1, {'severity': 'medium', 'tags': ['sqli']}),
                   ('sql', 2, {'severity': 'high', 'tags': ['xss']}),
                   ('xss', 3, {'severity': 'critical', 'tags': ['sqli'], 'classification': {'cwe-id': ['CWE-80']}})]
        n.write_text('\n\n'.join(json.dumps({'template-id': template, 'matched-at': url(i), 'info': info})
                                 for template, i, info in entries))
        buf = io.StringIO()
        w = Path(d) / 'w.json'
        w.write_text(json.dumps({'classifications': {'LDAP Injection': {'ref': {'CWE-90: LDAP': ''}}},
                                 'vulnerabilities': {'LDAP Injection': [
                                     {'url': url(1), 'heuristic': True}, {'url': url(3), 'heuristic': True}]}}))
        main(exp, z, n, w, buf)
        rows = [line.split('\t') for line in buf.getvalue().splitlines()]
        assert rows[-1] == ['Wapiti LDAP Injection (heuristic)', '2', '0', '0.0%'], rows[-1]
        rows = rows[:-1]
        assert rows[2:6] == [['both', '1', '1', '100.0%'], ['ZAP only', '1', '0', '0.0%'],
                             ['Nuclei only', '1', '1', '100.0%'], ['any', '3', '2', '66.7%']], rows
        assert rows[9:] == [['ZAP False positive', '1', '1', '100.0%'], ['ZAP Low', '3', '2', '66.7%'],
                            ['ZAP Medium', '2', '1', '50.0%'], ['ZAP High', '1', '1', '100.0%'],
                            ['ZAP Confirmed', '1', '0', '0.0%'], ['ZAP Medium or higher', '4', '2', '50.0%'],
                            ['Nuclei sql', '2', '1', '50.0%'], ['Nuclei xss', '1', '1', '100.0%']], rows
    print('selftest ok')


if __name__ == '__main__':
    selftest() if sys.argv[1:] == ['--selftest'] else main(*sys.argv[1:])
