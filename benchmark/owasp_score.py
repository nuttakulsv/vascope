#!/usr/bin/env python3
"""Score tools on OWASP Benchmark: Youden index = TPR - FPR per category, averaged and pooled across tests.

Input files use the scorecard CSV format shipped with BenchmarkJava:
    test name, category, CWE, real vulnerability, identified by tool, pass/fail
Pass several files to compare tools; '+' joins files into one combined tool (a test counts as
identified if any member identified it), e.g. zap.csv+findsecbugs.csv.

    python3 owasp_score.py results/*.csv 'combo=zap.csv+findsecbugs.csv'
    python3 owasp_score.py --split even new-rules.csv      (score only even-numbered tests)

Tuning rules on the tests that score them overfits. Tune with --split even, then report --split odd: tests the
tuning never saw. A large gap between the two halves means the gain will not carry over to real code.
"""
import re
import csv
import os
import sys

CATEGORIES = ['cmdi', 'xss', 'securecookie', 'ldapi', 'pathtraver', 'sqli', 'trustbound', 'crypto', 'hash',
              'weakrand', 'xpathi']


def load(path):
    """{test: (category, real, identified)}"""
    rows = {}
    with open(path) as f:
        for r in csv.reader(f):
            if not r or r[0].startswith('#'):
                continue
            r = [x.strip() for x in r]
            rows[r[0]] = (r[1], r[3] == 'true', r[4] == 'true')
    return rows


def combine(parts):
    base = parts[0]
    for p in parts[1:]:
        assert p.keys() == base.keys(), 'combined tools must cover the same Benchmark version'
    return {t: (c, real, any(p[t][2] for p in parts)) for t, (c, real, _) in base.items()}


def score(rows):
    """{category: (tpr, fpr, youden)} plus 'average' over categories with both classes and 'pooled' over all tests."""
    out = {}
    for cat in CATEGORIES:
        sel = [(real, ident) for c, real, ident in rows.values() if c == cat]
        if not sel:
            continue
        pos = sum(1 for real, _ in sel if real)
        neg = len(sel) - pos
        if not pos or not neg:
            print(f'note: skipping {cat} (no {"positives" if not pos else "negatives"})', file=sys.stderr)
            continue
        tpr = sum(1 for real, ident in sel if real and ident) / pos
        fpr = sum(1 for real, ident in sel if not real and ident) / neg
        out[cat] = (tpr, fpr, tpr - fpr)
    if out:
        out['average'] = tuple(sum(v[i] for v in out.values()) / len(out) for i in range(3))
    pos = sum(real for _, real, _ in rows.values())
    neg = len(rows) - pos
    if pos and neg:
        tpr = sum(real and ident for _, real, ident in rows.values()) / pos
        fpr = sum(not real and ident for _, real, ident in rows.values()) / neg
        out['pooled'] = (tpr, fpr, tpr - fpr)
    return out


def label(path):
    name = os.path.basename(path).rsplit('.', 1)[0]
    return name.replace('Benchmark_v1.2_Scorecard_for_', '').replace('Benchmark_v1.1_Scorecard_for_', '')


def split(rows, half):
    keep = 0 if half == 'even' else 1
    return {t: v for t, v in rows.items() if int(re.search(r'\d+', t).group()) % 2 == keep}


def main(args):
    half = None
    if args[:1] == ['--split']:
        if len(args) < 2 or args[1] not in ('even', 'odd'):
            sys.exit('--split takes even or odd')
        half, args = args[1], args[2:]
    tools = {}
    for arg in args:
        name, _, spec = arg.rpartition('=') if '=' in arg else (None, None, arg)
        files = spec.split('+')
        rows = combine([load(f) for f in files])
        tools[name or label(files[0])] = split(rows, half) if half else rows
    scores = {name: score(rows) for name, rows in tools.items()}
    cats = [c for c in CATEGORIES if any(c in s for s in scores.values())] + ['average', 'pooled']
    print('tool,' + ','.join(cats))
    for name, s in scores.items():
        values = []
        for c in cats:
            precision = 1 if c == 'pooled' else 0
            values.append(f'{s[c][2] * 100:.{precision}f}' if c in s else '')
        print(name + ',' + ','.join(values))
    return scores


def selftest():
    import io
    import subprocess
    import tempfile
    from contextlib import redirect_stderr, redirect_stdout
    d = tempfile.mkdtemp()
    a, b = os.path.join(d, 'a.csv'), os.path.join(d, 'b.csv')
    rows = [('T1', 'sqli', 'true'), ('T2', 'sqli', 'true'), ('T3', 'sqli', 'false'), ('T4', 'sqli', 'false')]
    for path, hits in ((a, {'T1', 'T3'}), (b, {'T2'})):
        with open(path, 'w') as f:
            f.write('# header\n' + ''.join(f'{t}, {c}, 89, {r}, {str(t in hits).lower()}, x\n' for t, c, r in rows))
    s = score(load(a))['sqli']
    assert s == (0.5, 0.5, 0.0), s
    s = score(combine([load(a), load(b)]))['sqli']
    assert s == (1.0, 0.5, 0.5), s
    assert set(split(load(a), 'even')) == {'T2', 'T4'} and set(split(load(a), 'odd')) == {'T1', 'T3'}
    one_class = {'T5': ('xss', True, True), 'T6': ('cmdi', False, False)}
    notes = io.StringIO()
    with redirect_stderr(notes):
        assert score(dict(load(a), **one_class)) == {
            'sqli': (0.5, 0.5, 0.0), 'average': (0.5, 0.5, 0.0), 'pooled': (2 / 3, 1 / 3, 1 / 3)}
        assert score(one_class) == {'pooled': (1.0, 0.0, 1.0)}
        assert score({'T5': one_class['T5']}) == {}
    assert 'skipping xss (no negatives)' in notes.getvalue() and 'skipping cmdi (no positives)' in notes.getvalue()
    output = io.StringIO()
    with redirect_stdout(output):
        main([f'combo={a}+{b}'])
    assert output.getvalue() == 'tool,sqli,average,pooled\ncombo,50,50,50.0\n'
    for args in (['--split', 'invalid', a], ['--split']):
        bad = subprocess.run([sys.executable, '-O', __file__, *args], capture_output=True, text=True)
        assert bad.returncode != 0 and '--split takes even or odd' in bad.stderr
    print('selftest ok')


if __name__ == '__main__':
    selftest() if sys.argv[1:] == ['--selftest'] else main(sys.argv[1:])
