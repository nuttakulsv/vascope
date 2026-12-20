#!/usr/bin/env python3
"""Score a VAScope run against a ground-truth file such as juice-shop-20.5.0-truth.csv.

    .venv/bin/python benchmark/truth_score.py out/<run> benchmark/juice-shop-20.5.0-truth.csv
    .venv/bin/python benchmark/truth_score.py burp.xml   benchmark/juice-shop-20.5.0-truth.csv   (another tool's export)

VAScope runs are scored from the same parsed findings as the report, before report-specific severity
adjustments, corroboration and enrichment. External exports are read through formats.py.
Match syntax: clauses separated by ' | ' (any clause may match); inside a clause 'key=value' terms joined by
'&' must all hold. Keys: cwe=89/79 (any of), pkg=a/b (dependency name, any of), category=Secret,
where=REGEX (finding URL, file or asset), title=REGEX.
"""
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import report  # noqa: E402
import formats  # noqa: E402

# A finding counts for a CWE when it carries that CWE or a parent/child in the same family (CWE hierarchy).
# Written down so every tool is scored by the same rule.
EQUIV = {79: {79, 80, 116}, 89: {89, 564, 943}, 22: {22, 23, 36, 73}, 78: {77, 78}, 611: {611, 827},
         327: {326, 327, 328, 916}, 328: {327, 328, 916}, 916: {327, 328, 916}, 94: {94, 95}, 95: {94, 95}}
TIERS = {'A': 'scanner-detectable', 'B': 'needs login or multi-step', 'C': 'not a scanner target',
         'S': 'needs SAST', 'X': 'DoS, excluded by policy'}


def findings(out):
    if os.path.isfile(out):  # Burp, Nessus, SARIF or Snyk export: see formats.py
        F = report.Findings()
        formats.load(F, out)
        return list(F.values())
    meta_path = os.path.join(out, 'meta.json')
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    F = report.Findings()
    for name, fn in report.LOADERS:
        p = os.path.join(out, name)
        if os.path.exists(p) and os.path.getsize(p):
            fn(F, p, meta.get('code_path'))
    return list(F.values())


def term_holds(f, key, value):
    if key == 'cwe':
        wanted = {w for c in value.split('/') for w in EQUIV.get(int(c), {int(c)})}
        return bool(f['cwe'] & {f'CWE-{c}' for c in wanted})
    if key == 'pkg':
        return f['category'] == 'Dependency' and f['asset'].rsplit('@', 1)[0] in value.split('/')
    if key == 'category':
        return f['category'] == value
    if key == 'where':
        return any(re.search(value, str(w)) for w in f['locs'] | {f.get('asset', '')})
    if key == 'title':
        return bool(re.search(value, f.get('title', '')))
    raise ValueError(f'unknown match key {key}')


def matches(f, rule):
    for clause in rule.split(' | '):
        terms = [t.split('=', 1) for t in clause.strip().split('&')]
        if all(term_holds(f, k, v) for k, v in terms):
            return True
    return False


def score(found, truth):
    rows = []
    for t in truth:
        hits = [f for f in found if t['match'] and matches(f, t['match'])]
        rows.append(dict(t, hit=bool(hits), tools=sorted({x for f in hits for x in f['tools']})))
    return rows


def main(out, truth_path):
    truth = list(csv.DictReader(open(truth_path)))
    challenges = [c for t in truth for c in t['challenges'].split()]
    assert len(challenges) == len(set(challenges)), 'a challenge is listed twice'
    rows = score(findings(out), truth)
    tier_a = [r for r in rows if r['tier'] == 'A']
    for r in tier_a:
        print(f"{'FOUND ' if r['hit'] else 'missed'} {r['id']:<28} {','.join(r['tools']) or '-':<22} {r['note']}")
    found = sum(r['hit'] for r in tier_a)
    print(f'\nTier A: {found}/{len(tier_a)} distinct vulnerabilities found ({found / len(tier_a):.0%})')
    print(f'Challenges covered by tier A: {sum(len(r["challenges"].split()) for r in tier_a)} of {len(challenges)}')
    for tier, desc in TIERS.items():
        print(f'  tier {tier} ({desc}): {sum(len(r["challenges"].split()) for r in rows if r["tier"] == tier)} challenges')
    return rows


def selftest():
    f = {'category': 'Web', 'title': 'SQL Injection', 'cwe': {'CWE-89'}, 'asset': 'h:80',
         'locs': {'http://h/rest/products/search?q=1'}, 'tools': {'zap'}}
    dep = {'category': 'Dependency', 'title': 'x', 'cwe': set(), 'asset': 'jsonwebtoken@0.4.0', 'locs': set(),
           'tools': {'trivy'}}
    assert matches(f, 'cwe=89&where=/rest/products/search')
    assert not matches(f, 'cwe=79&where=/rest/products/search')
    assert matches(f, 'cwe=79 | title=(?i)sql injection')
    assert matches(dict(f, cwe={'CWE-116'}), 'cwe=79') and not matches(dict(f, cwe={'CWE-116'}), 'cwe=89')
    assert matches(dep, 'pkg=sanitize-html/jsonwebtoken') and not matches(f, 'pkg=jsonwebtoken')
    rows = score([f, dep], [{'id': 'a', 'tier': 'A', 'challenges': 'x', 'match': 'cwe=89', 'note': ''},
                            {'id': 'b', 'tier': 'B', 'challenges': 'y', 'match': '', 'note': ''}])
    assert rows[0]['hit'] and rows[0]['tools'] == ['zap'] and not rows[1]['hit']
    print('selftest ok')


if __name__ == '__main__':
    selftest() if sys.argv[1:] == ['--selftest'] else main(*sys.argv[1:3])
