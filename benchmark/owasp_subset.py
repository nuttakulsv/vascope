#!/usr/bin/env python3
"""Cut the OWASP Benchmark OpenAPI spec down to the categories a DAST tool can see, optionally every Nth test.

usage: owasp_subset.py openapi.yaml expectedresults-1.2.csv [--every N] > subset.yaml
`--every N` keeps tests whose numeric ID is divisible by N. Sampling may change the proportion of real
and safe cases within each category.
"""
import argparse, csv, re, sys

DAST = {'cmdi', 'pathtraver', 'sqli', 'xss', 'securecookie', 'ldapi', 'xpathi'}  # crypto, hash, weakrand, trustbound
                                                                                 # leave nothing to see over HTTP


def subset(spec_lines, wanted):
    out, keep = [], True
    for line in spec_lines:
        m = re.match(r'  /[^/]+/(BenchmarkTest\d+):', line)
        if m:
            keep = m.group(1) in wanted
        elif not line.startswith('    '):
            keep = True  # header, paths:, components ...
        if keep:
            out.append(line)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('spec'); ap.add_argument('expected'); ap.add_argument('--every', type=int, default=1)
    a = ap.parse_args()
    rows = [r for r in csv.reader(open(a.expected)) if r and not r[0].startswith('#') and r[1] in DAST]
    wanted = {r[0] for r in rows if int(r[0][-5:]) % a.every == 0}
    sys.stdout.writelines(subset(open(a.spec).readlines(), wanted))
    print(f'{len(wanted)} tests kept', file=sys.stderr)


if __name__ == '__main__':
    if sys.argv[1:] == ['--selftest']:
        spec = ['paths:\n', '  /a-00/BenchmarkTest00001:\n', '    post: {}\n', '  /b-00/BenchmarkTest00002:\n',
                '    get: {}\n', 'components: {}\n']
        assert subset(spec, {'BenchmarkTest00002'}) == ['paths:\n', '  /b-00/BenchmarkTest00002:\n', '    get: {}\n',
                                                        'components: {}\n']
        print('selftest ok')
    else:
        main()
