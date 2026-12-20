#!/usr/bin/env python3
"""Head-to-head: a VAScope run against another scanner's export of the same target.

    .venv/bin/python benchmark/compare.py out/<run> burp.xml          [--csv diff.csv] [--min-severity Low]
    .venv/bin/python benchmark/compare.py out/<run> scan.nessus
    .venv/bin/python benchmark/compare.py out/<run> codeql.sarif snyk.json

Exports: Burp Suite XML, Nessus .nessus, SARIF (CodeQL, Snyk Code, Checkmarx ...), Snyk JSON (see formats.py).
Two findings are the same issue when (written down here so the result can be checked):
- dependency: same package and version, and a shared advisory id (CVE or GHSA)
- source code: same file name and the same CWE family (tools often report different lines for one flaw);
  without a CWE, same file name and line
- web, network, TLS: same host:port and the same CWE family, or the same host and a shared CVE
- secret, config: same location
Info-level findings are left out by default: they are inventory (open ports, banners, technologies).
"""
import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import report  # noqa: E402
import formats  # noqa: E402
from truth_score import findings  # noqa: E402

SEV = ['Critical', 'High', 'Medium', 'Low', 'Info']
FAMILIES = [{79, 80, 116}, {89, 564, 943}, {22, 23, 36, 73}, {77, 78}, {611, 827}, {326, 327, 328, 759, 916},
            {94, 95}, {614, 1004}, {330, 338}]
ROOT = {c: min(family) for family in FAMILIES for c in family}
REMOTE = {'Web', 'Network', 'TLS'}


def family(cwe):
    n = int(str(cwe).split('-')[-1])
    return ROOT.get(n, n)


def keys(f):
    cat, asset = f['category'], f.get('asset', '')
    roots = {family(c) for c in f['cwe']}
    if cat == 'Dependency':
        name, _, version = asset.rpartition('@')
        return {('dep', name.lower(), version, a.upper()) for a in set(f.get('adv') or ()) | f['cve']}
    if cat == 'Code':
        path, _, line = asset.rpartition(':')
        name = os.path.basename(path)
        return {('code', name, r) for r in roots} or {('code', name, line)}
    if cat in REMOTE:
        return {('remote', asset, r) for r in roots} | {('cve', asset.split(':')[0], c) for c in f['cve']}
    return {(cat, asset)}


def compare(ours, theirs, min_severity='Low'):
    limit = SEV.index(min_severity)
    ours = [f for f in ours if SEV.index(f['severity']) <= limit]
    theirs = [f for f in theirs if SEV.index(f['severity']) <= limit]
    our_keys = set().union(*map(keys, ours)) if ours else set()
    their_keys = set().union(*map(keys, theirs)) if theirs else set()
    rows = [dict(f, side='VAScope', matched=bool(keys(f) & their_keys)) for f in ours]
    rows += [dict(f, side='other', matched=bool(keys(f) & our_keys)) for f in theirs]
    return rows


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('run', help='VAScope output folder')
    ap.add_argument('exports', nargs='+', help='other tool exports')
    ap.add_argument('--min-severity', default='Low', choices=SEV)
    ap.add_argument('--csv', help='write every finding with its match status here')
    a = ap.parse_args(argv)
    ours = findings(a.run)
    theirs, names = report.Findings(), set()
    meta = os.path.join(a.run, 'meta.json')
    root = json.load(open(meta)).get('code_path') if os.path.exists(meta) else None
    for path in a.exports:
        names |= formats.load(theirs, path, root)
    other = ' + '.join(sorted(names))
    rows = compare(ours, list(theirs.values()), a.min_severity)
    cats = [c for c in report.CATS if any(r['category'] == c for r in rows)]
    print(f'VAScope ({a.run}) vs {other}; findings below {a.min_severity} left out\n')
    print(f"{'category':<11}{'found by both':>15}{'VAScope only':>14}{other + ' only':>{max(14, len(other) + 7)}}")
    for c in cats:
        mine = [r for r in rows if r['category'] == c and r['side'] == 'VAScope']
        their = [r for r in rows if r['category'] == c and r['side'] == 'other']
        both = f"{sum(r['matched'] for r in mine)} / {sum(r['matched'] for r in their)}"
        print(f"{c:<11}{both:>15}{sum(not r['matched'] for r in mine):>14}"
              f"{sum(not r['matched'] for r in their):>{max(14, len(other) + 7)}}")
    print('  (found by both: matched VAScope findings / matched findings of the other tool)')
    missed = sorted((r for r in rows if r['side'] == 'other' and not r['matched']),
                    key=lambda r: (SEV.index(r['severity']), r['category']))
    if missed:
        print(f'\nFound only by {other} (what VAScope missed), most severe first:')
        for r in missed[:40]:
            print(f"  {r['severity']:<8} {r['category']:<10} {r['title'][:60]:<60} {r.get('asset', '')}")
        if len(missed) > 40:
            print(f'  ... {len(missed) - 40} more (see --csv)')
    if a.csv:
        with open(a.csv, 'w', newline='') as out:
            w = csv.writer(out)
            w.writerow(['side', 'matched', 'category', 'severity', 'title', 'asset', 'cwe', 'cve', 'tools'])
            for r in rows:
                w.writerow([r['side'], r['matched'], r['category'], r['severity'], r['title'], r.get('asset', ''),
                            ' '.join(sorted(r['cwe'])), ' '.join(sorted(r['cve'])), ' '.join(sorted(r['tools']))])
    return rows


def selftest():
    def f(cat, asset, sev='High', cwe=(), cve=(), adv=(), title='t'):
        return {'category': cat, 'asset': asset, 'severity': sev, 'cwe': set(cwe), 'cve': set(cve), 'adv': set(adv),
                'title': title, 'tools': {'x'}}
    ours = [f('Web', 'h:443', cwe={'CWE-89'}), f('Code', 'src/A.java:10', cwe={'CWE-89'}),
            f('Dependency', 'lodash@4.17.11', cve={'CVE-2019-10744'}), f('Web', 'h:443', sev='Info', cwe={'CWE-200'}),
            f('Network', '10.0.0.5:443', cve={'CVE-2024-38476'}), f('Code', 'lib/b.ts:7')]
    theirs = [f('Web', 'h:443', cwe={'CWE-564'}),               # same SQLi family
              f('Code', 'app/src/A.java:14', cwe={'CWE-89'}),  # other line, same file and CWE
              f('Dependency', 'lodash@4.17.11', adv={'SNYK-JS-LODASH-450202', 'CVE-2019-10744'}),
              f('Web', 'h:443', cwe={'CWE-79'}),                # XSS VAScope did not see
              f('Web', 'h:443', sev='Info', cwe={'CWE-200'}),   # info: left out
              f('TLS', '10.0.0.5:443', cve={'CVE-2024-38476'}),  # same CVE, other category label
              f('Code', 'b.ts:7'), f('Code', 'b.ts:9')]          # no CWE: file and line must agree
    rows = compare(ours, theirs)
    assert [r['matched'] for r in rows if r['side'] == 'VAScope'] == [True, True, True, True, True]
    assert [r['matched'] for r in rows if r['side'] == 'other'] == [True, True, True, False, True, True, False]
    print('selftest ok')


if __name__ == '__main__':
    selftest() if sys.argv[1:] == ['--selftest'] else main(sys.argv[1:])
