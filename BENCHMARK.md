# Benchmarks

How well VAScope finds known vulnerabilities, measured against ground truth, next to published numbers for
commercial tools. The scripts in [`benchmark/`](benchmark/) reproduce VAScope's scores, test-level agreement,
alert precision and Juice Shop coverage from the scanner outputs. Published third-party figures come from
the cited sources.

**Bottom line**

- **Source code (SAST):** on the OWASP Benchmark, VAScope's SAST stage scores **75**: 77 on the half of the
  tests its rules were never tuned on. Every commercial SAST tool in OWASP's published scorecards scores
  between 17 and 33. In a vendor-run test (not checked by us), Snyk Code scored 72 and CodeQL 62.
- **Running web app (DAST):** ZAP and Nuclei together score 30.4 (pooled informedness over all 2,740 tests).
  A 2024 study on the same measure gave Burp Suite Pro 35.1, ZAP 27.1 and Acunetix 20.3. VAScope finds
  more of the SQL injection tests than Burp did (88% against 69%), at the cost of false positives, and
  finds no LDAP or XPath injection.
- **Juice Shop, all stages together:** 10 of the 16 vulnerabilities a scanner should find (62%). No
  single tool finds more than 4 of them.
- **Combining tools works only where the tools see different things.** Trivy and Grype agree on 95% of
  dependency findings, so the second tool mostly adds confidence. SAST and DAST see different things, and
  together they found more of Juice Shop than either did alone. FindSecBugs added nothing on top of Semgrep
  and lowered the score, so it was dropped.

## How the scoring works

**OWASP Benchmark** (Java, v1.2, 2,740 test cases) contains real vulnerabilities and look-alikes that are
safe. For each category, a tool's score is the *Youden index*: true-positive rate minus false-positive rate,
times 100.

- 0 means the tool cannot tell a real flaw from a safe look-alike. Flagging everything scores 0.
- 100 means every real flaw is found and nothing safe is flagged.
- The full Benchmark score averages all 11 categories, as in OWASP's own scorecards. For subsets, the
  scorer averages only categories with both real and safe cases.
- The headline DAST score uses pooled informedness (the `pooled` column in `owasp_score.py`). It is
  100 × (true positives / all real tests − false positives / all safe tests).

A finding counts for a test when it sits in that test (its source file or its URL) and carries a CWE from the
same family as the test's CWE. The families are written down in
[`benchmark/owasp_results.py`](benchmark/owasp_results.py), so a score can be checked rather than tuned.

**OWASP Juice Shop 20.5.0** is a deliberately vulnerable Node.js and Angular shop. Its 118 challenges are
listed in [`benchmark/juice-shop-20.5.0-truth.csv`](benchmark/juice-shop-20.5.0-truth.csv), and each is put in
a tier:

| Tier | Meaning | Count |
|---|---|---|
| A | an automated scanner should find it | 16 distinct vulnerabilities (31 challenges) |
| B | needs a business-logic step or a second account | 41 |
| C | puzzles, social engineering, OSINT | 42 |
| S / X | code-only / not applicable | 1 / 3 |

Only tier A is scored. A scanner that solves tier B or C is a penetration tester, not a scanner.

## Source code: OWASP Benchmark (SAST)

| Tool | Benchmark version | Score |
|---|---|---|
| **VAScope SAST** (opengrep 2.2.0 with intra-file taint + VAScope's own Java rules) | 1.2 | **75** |
| VAScope's Java rules on Semgrep CE 1.190.0 (fallback when opengrep is not installed) | 1.2 | 51 |
| opengrep 2.2.0 with intra-file taint + opengrep-rules f1d2b56 | 1.2 | 68 |
| Semgrep CE 1.190.0 + opengrep-rules f1d2b56 (VAScope's previous default) | 1.2 | 44 |
| FindSecBugs 1.14.0 on SpotBugs, run by us | 1.2 | 36 |
| Commercial SAST-01 … SAST-06, OWASP published scorecards (2016, anonymized) | 1.1 | 17, 31, 25, 33, 19, 33 |
| SonarQube Java plugin 3.14, OWASP published | 1.2 | 33 |
| FindSecBugs 1.4.6, OWASP published | 1.2 | 39 |
| Snyk Code / CodeQL 2.27.7 / OpenGrep 1.28.0, vendor-run by Cycode (Dec 2026), not checked by us | 1.2 | 72 / 62 / 50 |

**Held-out check.** The Java rules (in [`rules/java`](rules/java)) were written and tuned looking only at
even-numbered test cases. The odd-numbered half was scored once, at the end:

| Half | VAScope SAST | Previous default |
|---|---|---|
| Even tests (used for tuning) | 71 | 46 |
| Odd tests (never seen while tuning) | **77** | 42 |

The half nobody tuned on scores higher, not lower. That is good evidence the gain does not come from
fitting the test suite, but it is not proof. The split goes by test number, and generated test cases can
repeat. 16 tests (0.6%) have a twin in the other half whose code is the same apart from names and string
literals. Leaving those 16 out moves each half by 0.1.
The rules name only standard APIs, such as the Servlet and Spring request accessors, JDBC, `Runtime.exec`,
JNDI, `javax.xml.xpath` and `java.io`. They contain nothing specific to OWASP Benchmark. Rebuild the split
with `owasp_score.py --split even|odd`.

Per category, full Benchmark (true-positive rate / false-positive rate → score):

| Category | VAScope SAST | Previous default |
|---|---|---|
| Command injection | 91 / 24 → 67 | 93 / 87 → 6 |
| Cross-site scripting | 89 / 14 → 75 | 82 / 52 → 30 |
| Insecure cookie | 100 / 0 → 100 | 100 / 0 → 100 |
| LDAP injection | 89 / 22 → 67 | 96 / 88 → 9 |
| Path traversal | 86 / 30 → 57 | 90 / 79 → 12 |
| SQL injection | 94 / 26 → 68 | 93 / 73 → 20 |
| Trust boundary | 87 / 47 → 40 | 52 / 42 → 10 |
| Weak encryption | 100 / 0 → 100 | 100 / 0 → 100 |
| Weak hash | 69 / 0 → 69 | 69 / 0 → 69 |
| Weak random | 100 / 0 → 100 | 100 / 0 → 100 |
| XPath injection | 93 / 15 → 78 | 93 / 65 → 28 |

What the numbers say:

- **Data flow across functions is what separates real injection from look-alikes.** Most Benchmark tests pass
  user input through a helper method in the same file. Semgrep CE analyses one function at a time, so it
  cannot tell whether the helper returns the input or a constant, and it flags nearly every sink. opengrep's
  intra-file taint analysis follows the value through the helper. With the same rules, that alone raised
  the score from 51 to 75. False positives on injection fell from 44–88% to 14–30%, and recall barely
  moved.
- **Rule packs matter as much as the engine.** On the same engine, VAScope's taint rules score 75 against
  68 for opengrep-rules. Running both packs without CWE filtering scored 65, because the other pack's
  pattern rules brought their false positives back. The current pipeline drops overlapping third-party
  Java findings before reporting.
- **Speed.** The SAST stage on the full Benchmark took 33 s, and on Juice Shop 7 s (Semgrep CE: 45 s).
- **Juice Shop did not regress.** The SAST stage still finds the same 4 of the 16 tier-A vulnerabilities on
  JavaScript and TypeScript, where opengrep-rules is still used.
- **Comparison with commercial tools.** 75 is above every published commercial scorecard (17–33) and above
  the vendor-run numbers for Snyk Code (72) and CodeQL (62). Those vendor-run numbers come from Cycode and
  were not checked by us; Cycode reports 95 for its own tool. Run a commercial SAST tool on the Benchmark and
  score its SARIF with the same scripts (see below) for a direct comparison.
- **FindSecBugs was dropped.** It flags every injection sink it sees, so adding it raised false positives
  without finding anything new.

## Running web app: OWASP Benchmark (DAST)

The Benchmark app ran on Tomcat at `https://localhost:8443/benchmark/`. VAScope ran with `--active`
enabled and the default ZAP active-scan duration of 30 minutes. It also got the Benchmark's own OpenAPI
spec, cut down to the 7 categories visible over HTTP and converted to JSON so Nuclei could read it.
The run took 88 minutes.

Scored using pooled informedness over all 2,740 tests (1,415 real, 1,325 safe), the measure used by Thota & Vemula:

| Tool | True-positive rate | False-positive rate | Informedness |
|---|---|---|---|
| **VAScope DAST (ZAP + Nuclei)** | 33.0 | 2.6 | **30.4** |
| Burp Suite Pro (Thota & Vemula 2024) | 35.1 | 0 | 35.1 |
| ZAP (same study) | 31 | 4 | 27.1 |
| Acunetix (same study) | 21.6 | 1.3 | 20.3 |
| ZAP, OWASP published scorecard (2016) | 17.3 | 0.1 | 17.2 |

Per category (true-positive rate / false-positive rate → score), next to published numbers:

| Category | VAScope (ZAP + Nuclei) | ZAP part | Nuclei part | ZAP daily run (zaproxy.org) | Burp Suite Pro, found (Dibbets 2024) |
|---|---|---|---|---|---|
| SQL injection | 88 / 15 → **73** | 59 / 4 → 55 | 88 / 11 → 76 | 63 / 1 → 62 | 69% |
| Cross-site scripting | 56 / 0 → 56 | 56 / 0 → 56 | 56 / 0 → 56 | 76 / 0 → 76 | 76% |
| Command injection | 37 / 0 → 37 | 37 / 0 → 37 | – | 54 / 0 → 54 | 52% |
| Insecure cookie | 81 / 0 → 81 | 81 / 0 → 81 | – | – | 61% |
| Path traversal | 11 / 0 → 11 | 11 / 0 → 11 | – | 1 / 0 → 1 | 38% |
| LDAP injection | 0 | 0 | – | – | 70% |
| XPath injection | 0 | 0 | – | – | 53% |

Averaged over all 11 categories (OWASP's scorecard measure), VAScope scores 23; ZAP's 2016 scorecard
scores 18. Weak crypto, weak hash, weak random and trust boundary score 0 for every DAST tool, because
nothing about them shows over HTTP.

What the numbers say:

- **Combining helped where the tools differ.** Nuclei DAST on every OpenAPI operation raised SQL injection
  from 55 to 73. The price is false positives: Nuclei's error-based SQL injection template flagged 11% of
  the safe SQL tests. In the report, confidence is *high* when two or more tools agree or ZAP's confidence
  is Medium or higher. Other findings are marked *needs review*. The reviewer sets the separate confirmation status.
- **ZAP lists a site-wide problem on 5 URLs by default.** VAScope raises that limit to collect more instances.
  The Excel report groups alerts by issue and displays evidence from up to three instances. That higher
  limit alone took insecure-cookie detection from 14 to 81.
- **30 minutes is not enough for 1,600 endpoints.** The more there is to scan, the less time each rule
  gets. An earlier run with fewer imported operations scored 53 on command injection, against 37 here.
  ZAP's own daily run, with longer limits, does better on XSS and command injection. Use
  `--active-minutes` for large applications.
- **The gaps against Burp Suite Pro** are LDAP and XPath injection (nothing found) and path traversal
  (11 against 38).
- **The conditions are not identical.** The 2024 study does not give tool versions or settings, and the
  Burp numbers from Dibbets are counts of detected real vulnerabilities, without a false-positive rate.
  Treat the comparison as indicative, not a ranking.

## All stages: OWASP Juice Shop 20.5.0

Every stage was run once, against Juice Shop on 127.0.0.1 and its source tree, with `--active`:

| Run | Tier A found |
|---|---|
| Dependencies, secrets and web (ZAP, Nuclei), before SAST was added | 6 / 16 (38%) |
| + SAST (Semgrep CE + opengrep-rules) | 9 / 16 (56%) |
| + VAScope's directory-listing Nuclei template, all stages in one run | **10 / 16 (62%)** |

**No single tool finds more than 4 of the 16.** Together they find 10, because each one sees a different
part of the application:

| Vulnerability | Found by | Why that tool |
|---|---|---|
| SQL injection, product search | ZAP, Nuclei, Semgrep | a GET parameter: every approach reaches it |
| SQL injection, login (JSON body) | Semgrep | the crawlers never send a JSON login body |
| Reflected XSS, order tracking | Semgrep | rendered by Angular in the browser; no browser crawl ran |
| Open redirect (allowlist checked with `includes()`) | Semgrep | needs a crafted bypass URL |
| Directory listing on `/ftp` | Nuclei (VAScope template) | ZAP has no rule for Express `serve-index` |
| Prometheus metrics without auth | Nuclei | an exposure template |
| Stack traces in error responses | ZAP | passive check on every response |
| Vulnerable libraries: sanitize-html, express-jwt, jsonwebtoken, notevil | Trivy and Grype | lock file and installed packages |

Missed, and what would close the gap:

| Vulnerability | Why it was missed |
|---|---|
| DOM XSS in the search box | needs a browser-driven crawl; VAScope does not run ZAP's AJAX spider yet (it needs a current Chrome) |
| Null-byte bypass on `/ftp` | needs a hand-crafted request |
| Directory listings on `/support/logs` and `/infrastructure` | nothing links to them, and common wordlists do not contain these paths |
| XXE through file upload | scanners do not upload files |
| Test credentials in the frontend bundle | a plain password with no secret pattern around it |

Notes, so the numbers can be checked:

- **Reflected XSS** is counted because Semgrep flags the exact sink, `bypassSecurityTrustHtml` with the
  order id interpolated (`track-result.component.ts:49`). The rule labels it CWE-116 (output encoding), so
  the scorer counts CWE-116 as part of the XSS family. Counting the CWE-79 label only, the result would be
  9 of 16.
- **Open redirect:** Semgrep flags the redirect itself (`routes/redirect.ts:18`). The flawed allowlist
  check it relies on is in `lib/insecurity.ts:136`.
- **The directory-listing template was written after the first run showed the gap.** It is generic:
  it recognizes the index pages of Apache, nginx, IIS, Tomcat, Jetty, Python and Express.
- **An earlier draft of the truth file was too loose.** It accepted any finding at all on `/file-upload`
  or `/redirect` as XXE or open redirect. It was tightened before these numbers were taken, which removed
  two matches.

For context only, since the ground truth and app version differ: Abdulghaffar et al. (2023) measured a
recall of 10% for ZAP and 5% for Arachni on Juice Shop, and 18% for the two combined.

## Dependencies: Trivy and Grype

On Juice Shop, after CVE ⇄ GHSA alias matching, there were 117 unique dependency findings:

| | Count |
|---|---|
| Found by both | 111 |
| Trivy only | 5 (3 of them High or Critical) |
| Grype only | 1 (High or Critical) |

The union finds 1% more than the better single tool. The real value of the second tool is the 95% overlap:
those findings are marked as high confidence, and reviewers can spend their time on the other 6. There is no
public ground-truth benchmark for dependency scanners. Both tools read the public advisory sources (NVD,
GitHub advisories, OSV, distribution feeds). Snyk and Black Duck add advisories from their own research
teams; a vulnerability that exists only in such a private database is invisible to VAScope.

## What is not measured

- **Network and TLS.** No public ground truth exists. A paired run against Nessus Essentials (free, up to
  5 IPs) on the same lab hosts is the practical comparison.
- **Burp Suite Pro, Invicti, Acunetix, AppScan and Qualys WAS on the same targets.** We have no licenses
  for them, and none of them publish OWASP Benchmark DAST scores. The academic numbers above are the best
  public reference. With a trial license, see [Compare a commercial tool yourself](#compare-a-commercial-tool-yourself).
- **Business logic, multi-step logins and access control** (Juice Shop tiers B and C). This is penetration
  testing work for any tool.

## Compare a commercial tool yourself

Run the commercial tool on the same lab target, export its findings, and score the export with the same
scripts. [`benchmark/formats.py`](benchmark/formats.py) reads these exports:

| Tool | Export | Score on OWASP Benchmark | Score on Juice Shop | Head-to-head with a VAScope run |
|---|---|---|---|---|
| Burp Suite Pro | Target > Site map > Issues > *Report issues* > XML (base64 requests not needed) | ✅ | ✅ | ✅ |
| Nessus, Nessus Essentials, Tenable | Export > *Nessus* (`.nessus`) | – | – | ✅ network, TLS and web |
| CodeQL, Snyk Code, Checkmarx, Veracode, SonarQube, Semgrep Pro | SARIF | ✅ | ✅ | ✅ |
| Snyk Open Source | `snyk test --all-projects --json` | – | ✅ | ✅ dependencies |

```bash
# Score the export against the known answers
python3 benchmark/owasp_results.py bench/BenchmarkJava/expectedresults-1.2.csv burp.xml > burp.csv
python3 benchmark/owasp_score.py "Burp Suite Pro=burp.csv" "VAScope DAST=dast.csv"
.venv/bin/python benchmark/truth_score.py burp.xml benchmark/juice-shop-20.5.0-truth.csv

# Head-to-head on any target, including a client system you are authorized to test:
# found by both, found only by VAScope, found only by the other tool (what VAScope missed)
.venv/bin/python benchmark/compare.py out/<run> scan.nessus --csv diff.csv
```

`compare.py` compares findings pairwise. Each finding matches if any finding on the other side meets the
rules below. The two matched counts can therefore differ. Info-level findings are excluded by default.

| Category | Matching rule |
|---|---|
| Dependency | Same package name (ignoring case), identical version and at least one shared advisory ID (ignoring case) |
| Code | Equal file paths or a suffix match at a directory boundary. Require a shared CWE family if both sides have usable CWEs, otherwise require matching line numbers. |
| Web, Network, TLS | Same host:port and shared CWE family, or same host and shared CVE. When both sides have URLs, at least one URL path must agree, ignoring the query string. |
| Secret, Config | Identical asset |

How the readers were checked:
- OWASP BenchmarkUtils ships small real exports in its test suite. The readers give the test cases and CWEs
  that OWASP's own tests expect for all ten we tried: Burp Suite Pro 2020.2, CodeQL 2.13 (two variants),
  Snyk Code, Semgrep Pro, Contrast Scan, Mend, PT Application Inspector, PVS-Studio and Datadog SAST.
- Scoring semgrep's SARIF export of OWASP Benchmark gives 44, the same as its JSON output.
- Comparing the Juice Shop run with a SARIF export from the same semgrep rules matches 53 of 53 code
  findings on both sides. A comparison of a tool with itself should show no differences.
- Two public `.nessus` files load: one with four findings and CVEs, and one that holds only a scan policy.

Before sending anything to a cloud service such as Snyk, check that the system owner allows it: VAScope
itself never sends a client's dependency list or code anywhere.

## Rebuild the numbers

Use the scanner outputs from the run you want to score and empty output directories for new scans.
For Juice Shop, place version 20.5.0 in `bench/juice-shop_20.5.0`, start the application locally on port
3000 and install the JavaScript and TypeScript rules from the opengrep-rules pack used for the measurement
(see "SAST rules" in [README.md](README.md)).

```bash
# OWASP Benchmark: SAST (install opengrep first, see README "SAST rules"; without it Semgrep CE scores 51)
git clone https://github.com/OWASP-Benchmark/BenchmarkJava bench/BenchmarkJava
./scan.sh --code bench/BenchmarkJava --only sast --out out/owasp-sast
python3 benchmark/owasp_results.py bench/BenchmarkJava/expectedresults-1.2.csv out/owasp-sast/semgrep.json > sast.csv
python3 benchmark/owasp_score.py "VAScope SAST=sast.csv" bench/BenchmarkJava/scorecard/*.csv
python3 benchmark/owasp_score.py --split odd "VAScope SAST=sast.csv"   # the half the rules were not tuned on
./cache/opengrep/opengrep scan --test rules/java                          # the rules' own unit tests (cached executable)

# OWASP Benchmark: DAST (app running on https://localhost:8443/benchmark/, see its README)
python3 benchmark/owasp_subset.py bench/BenchmarkJava/data/openapi.yaml \
  bench/BenchmarkJava/expectedresults-1.2.csv > subset.yaml
ruby -ryaml -rjson -e 'puts JSON.generate(YAML.safe_load(ARGF.read))' subset.yaml > subset.json  # Nuclei needs JSON
./scan.sh --target https://localhost:8443/benchmark/ --auth-ref "local lab" --only web --active \
  --openapi subset.json --out out/owasp-dast
python3 benchmark/owasp_results.py bench/BenchmarkJava/expectedresults-1.2.csv \
  out/owasp-dast/zap.json out/owasp-dast/nuclei.jsonl > dast.csv
python3 benchmark/owasp_score.py "VAScope DAST=dast.csv"                  # headline score in the pooled column
python3 benchmark/owasp_precision.py bench/BenchmarkJava/expectedresults-1.2.csv \
  out/owasp-dast/zap.json out/owasp-dast/nuclei.jsonl

# Juice Shop: every stage, then score against the challenge list
./scan.sh --code bench/juice-shop_20.5.0 --target http://127.0.0.1:3000 --auth-ref "local lab" --active --out out/js
.venv/bin/python benchmark/truth_score.py out/js benchmark/juice-shop-20.5.0-truth.csv
```

Sources for published numbers:

- OWASP Benchmark scorecards (2016), in the `scorecard/` folder of
  [OWASP-Benchmark/BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava)
- ZAP daily Benchmark run: <https://www.zaproxy.org/docs/scans/benchmark/>
- Potti et al., *ZAP 2.12 and 2.13 on OWASP Benchmark*, arXiv [2501.05907](https://arxiv.org/abs/2501.05907) (2025)
- Thota & Vemula, BTH MSc thesis (2024), Burp, ZAP and Acunetix on OWASP Benchmark:
  <https://www.diva-portal.org/smash/get/diva2:1875457/FULLTEXT01.pdf>
- Dibbets, Radboud MSc thesis (2024), Burp Suite Pro on OWASP Benchmark:
  <https://cs.ru.nl/masters-theses/2024/M_Dibbets___Improving_Burp_Scanner_using_benchmarks_and_BChecks.pdf>
- Abdulghaffar et al., *Computers* 12(11):235 (2023), ZAP and Arachni alone and combined:
  <https://www.mdpi.com/2073-431X/12/11/235>
- Cycode SAST benchmark (vendor-run, Dec 2026): <https://cycode.com/sast-benchmark/>
