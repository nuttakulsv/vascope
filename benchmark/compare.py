#!/usr/bin/env python3
"""Head-to-head: a VAScope run against another scanner's export of the same target.

    .venv/bin/python benchmark/compare.py out/<run> burp.xml          [--csv diff.csv] [--min-severity Low]
    .venv/bin/python benchmark/compare.py out/<run> scan.nessus
    .venv/bin/python benchmark/compare.py out/<run> codeql.sarif snyk.json

Exports: Burp Suite XML, Nessus .nessus, SARIF (CodeQL, Snyk Code, Checkmarx ...), Snyk JSON (see formats.py).
Two findings are the same issue when (written down here so the result can be checked):
- dependency: same package and version, and a shared advisory id (CVE or GHSA)
- source code: equal paths or one path ending in the other at a directory boundary, and the same CWE family;
  if either side lacks a CWE, the paths must match and the lines must agree
- web, network, TLS: same host:port and the same CWE family, or the same host and a shared CVE
  (when both carry URL locations, at least one URL path must agree, ignoring the query string)
- secret, config: same location
Info-level findings are left out by default: they are inventory (open ports, banners, technologies).
"""
import argparse
import csv
import json
import os
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..'))
import report  # noqa: E402
import formats  # noqa: E402
from truth_score import findings  # noqa: E402

SEV = ['Critical', 'High', 'Medium', 'Low', 'Info']
FAMILIES = [{79, 80, 116}, {89, 564, 943}, {22, 23, 36, 73}, {77, 78}, {611, 827}, {326, 327, 328, 759, 916},
            {94, 95}, {330, 338}]
ROOT = {c: min(family) for family in FAMILIES for c in family}
REMOTE = {'Web', 'Network', 'TLS'}


def family(cwe):
    try:
        n = int(str(cwe).split('-')[-1])
    except ValueError:
        return None
    return ROOT.get(n, n)


def url_paths(f):
    return {urlsplit(loc).path or '/' for loc in f.get('locs') or () if loc and '://' in loc}


def same(a, b):
    ca, cb = a['category'], b['category']
    aa, ab = a.get('asset', ''), b.get('asset', '')
    if ca != cb and not (ca in REMOTE and cb in REMOTE):
        return False
    if ca == 'Dependency':
        na, _, va = aa.rpartition('@')
        nb, _, vb = ab.rpartition('@')
        ia = {i.upper() for i in set(a.get('adv') or ()) | a['cve']}
        ib = {i.upper() for i in set(b.get('adv') or ()) | b['cve']}
        return na.lower() == nb.lower() and va == vb and bool(ia & ib)
    ra, rb = ({family(c) for c in f['cwe']} - {None} for f in (a, b))
    if ca == 'Code':
        pa, _, la = aa.rpartition(':')
        pb, _, lb = ab.rpartition(':')
        return (pa == pb or pa.endswith('/' + pb) or pb.endswith('/' + pa)) and \
            (bool(ra & rb) if ra and rb else la == lb)
    if ca in REMOTE:
        if not ((aa == ab and ra & rb) or (aa.rsplit(':', 1)[0] == ab.rsplit(':', 1)[0] and a['cve'] & b['cve'])):
            return False
        pa, pb = url_paths(a), url_paths(b)
        return not pa or not pb or bool(pa & pb)
    return aa == ab


def compare(ours, theirs, min_severity='Low'):
    limit = SEV.index(min_severity)
    ours = [f for f in ours if SEV.index(f['severity']) <= limit]
    theirs = [f for f in theirs if SEV.index(f['severity']) <= limit]
    rows = [dict(f, side='VAScope', matched=any(same(f, t) for t in theirs)) for f in ours]
    rows += [dict(f, side='other', matched=any(same(f, o) for o in ours)) for f in theirs]
    return rows


def csv_cell(value):
    return "'" + value if isinstance(value, str) and value.startswith(('=', '+', '-', '@', '\t', '\r')) else value


def write_csv(path, rows):
    with open(path, 'w', newline='') as out:
        w = csv.writer(out)
        w.writerow(['side', 'matched', 'category', 'severity', 'title', 'asset', 'cwe', 'cve', 'tools'])
        for r in rows:
            row = [r['side'], r['matched'], r['category'], r['severity'], r['title'], r.get('asset', ''),
                   ' '.join(sorted(r['cwe'])), ' '.join(sorted(r['cve'])), ' '.join(sorted(r['tools']))]
            w.writerow(map(csv_cell, row))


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
        write_csv(a.csv, rows)
    return rows


def selftest():
    import tempfile

    def f(cat, asset, sev='High', cwe=(), cve=(), adv=(), title='t', locs=()):
        return {'category': cat, 'asset': asset, 'severity': sev, 'cwe': set(cwe), 'cve': set(cve), 'adv': set(adv),
                'title': title, 'tools': {'x'}, 'locs': set(locs)}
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
    code = f('Code', 'admin/Auth.java:10', cwe={'CWE-89'})
    assert not same(code, f('Code', 'customer/Auth.java:10', cwe={'CWE-89'}))
    assert not same(code, f('Code', 'myadmin/Auth.java:10', cwe={'CWE-89'}))
    assert same(code, f('Code', 'app/admin/Auth.java:10'))
    assert not same(code, f('Code', 'app/admin/Auth.java:11'))
    assert same(code, dict(code, cwe={'NVD-CWE-noinfo'})) and family('NVD-CWE-Other') is None
    assert not same(code, f('Code', 'admin/Auth.java:11', cwe={'NVD-CWE-noinfo'}))
    assert not same(f('Web', 'h:443', cwe={'CWE-614'}), f('Web', 'h:443', cwe={'CWE-1004'}))
    xss = f('Web', 'h:443', cwe={'CWE-79'}, locs={'https://h/a?q=1'})
    assert not same(xss, dict(xss, locs={'https://h/b?q=1'}))
    assert same(xss, dict(xss, locs={'https://h/a?q=2', 'https://h/b'}))
    assert same(xss, dict(xss, locs={'h:443'}))
    ip = f('Network', '2001:db8::1:443', cve={'CVE-2024-38476'})
    assert same(ip, dict(ip, asset='2001:db8::1:80'))
    assert not same(ip, dict(ip, asset='2001:db8::2:443'))
    assert not same(dict(ip, locs={'https://[2001:db8::1]/a'}), dict(ip, locs={'https://[2001:db8::1]/b'}))
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'diff.csv')
        row = dict(f('Code', '+asset', cwe={'-cwe'}, cve={'@cve'}, title='=title'), side='VAScope', matched=True,
                   tools={'\ttool'})
        write_csv(path, [row, dict(row, title='\rtitle', asset='safe')])
        with open(path, newline='') as inp:
            saved = list(csv.DictReader(inp))
        assert [saved[0][k] for k in ('title', 'asset', 'cwe', 'cve', 'tools')] == \
            ["'=title", "'+asset", "'-cwe", "'@cve", "'\ttool"]
        assert saved[1]['title'] == "'\rtitle" and saved[1]['asset'] == 'safe' and saved[0]['matched'] == 'True'
    print('selftest ok')


if __name__ == '__main__':
    selftest() if sys.argv[1:] == ['--selftest'] else main(sys.argv[1:])
