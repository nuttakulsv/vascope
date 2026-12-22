# Benchmarks

How well VAScope finds known vulnerabilities, measured against ground truth, next to published numbers for
commercial tools. The scripts in [`benchmark/`](benchmark/) reproduce VAScope's scores, test-level agreement,
alert precision and Juice Shop coverage from the scanner outputs. Published third-party figures come from
the cited sources.

**Bottom line**

- **Source code (SAST):** on the OWASP Benchmark, VAScope's SAST stage scores **75**: 77 on the half of the
  tests its rules were never tuned on. Every commercial SAST tool in OWASP's published scorecards scores
  between 17 and 33. In a vendor-run test (not checked by us), Snyk Code scored 72 and CodeQL 62.
- **Running web app (DAST):** ZAP + Nuclei score **34.2** with default scan budgets. One run of ZAP,
  Nuclei and Wapiti with `--wapiti-minutes 90` scores **36.9**. Burp Suite Pro scored 35.1 in a 2024 study. ZAP + Nuclei found 90% of real SQL injection tests against Burp's 69%,
  and flagged 16% of safe SQL tests.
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

The OWASP Benchmark v1.2 app ran on Tomcat at `https://localhost:8443/benchmark/`. Pooled informedness
covers all 2,740 tests (1,415 real, 1,325 safe), as in Thota & Vemula. The 11-category average uses
OWASP's scorecard measure.

### ZAP + Nuclei baseline

The measured run used `--active --rate 300`, the default 30-minute ZAP active scan and the 7-category
OpenAPI subset converted to JSON. ZAP scanned headers and cookies, as VAScope does by default. Beta
rules were still installed for this run and raised no alerts.

The run took 2,612 s (44 min). Katana took 120 s, Nuclei 597 s (main 150 s, paths 6.4 s, DAST 9.2 s,
OpenAPI 432 s) and ZAP 1,886 s.

| Tool | True-positive rate (%) | False-positive rate (%) | Informedness | 11-category average |
|---|---|---|---|---|
| ZAP + Nuclei | 37.0 | 2.7 | **34.2** | 25 |
| ZAP part | 33.9 | 0.8 | 33.1 | 25 |
| Nuclei part | 26.5 | 2.0 | 24.5 | 12 |

Per category, rates are percentages in the form true-positive rate / false-positive rate → score.

| Category | VAScope (ZAP + Nuclei) | ZAP part | Nuclei part | ZAP daily run (zaproxy.org) | Burp Suite Pro, found (Dibbets 2024) |
|---|---|---|---|---|---|
| SQL injection | 90 / 16 → 74 | 74 / 4 → 69 | 88 / 11 → 76 | 63 / 1 → 62 | 69% |
| Cross-site scripting | 76 / 0 → 76 | 76 / 0 → 76 | 56 / 0 → 56 | 76 / 0 → 76 | 76% |
| Command injection | 37 / 0 → 37 | 37 / 0 → 37 | 0 | 54 / 0 → 54 | 52% |
| Insecure cookie | 81 / 0 → 81 | 81 / 0 → 81 | 0 | – | 61% |
| Path traversal | 14 / 0 → 14 | 14 / 0 → 14 | 0 | 1 / 0 → 1 | 38% |
| LDAP injection | 0 | 0 | 0 | – | 70% |
| XPath injection | 0 | 0 | 0 | – | 53% |

The Burp column gives the share of real vulnerabilities Dibbets found, without a false-positive rate.

### Adding Wapiti

Wapiti 3.3.8 runs after ZAP with `--active`. It uses `sql` for error-based SQL and XPath injection,
`file` for path traversal and `ldap` for LDAP injection. On the Benchmark, `exec` and `xss` found
nothing beyond ZAP + Nuclei. The blind payloads in `exec` took the most time.

Each live target gets a share of `--wapiti-minutes`, which defaults to `--active-minutes`. A tenth goes to
the crawl and the rest is split evenly across the three modules. Wapiti's `--max-scan-time` limits only the
crawl, so each module gets its own `--max-attack-time`. Wapiti crawls links and forms itself and is seeded
only with routes from JavaScript bundles. Seeding katana's URLs doubled the work on the Benchmark without
finding more. VAScope builds the scoped OpenAPI spec once so Nuclei and Wapiti can each use it even if the
other is missing. Wapiti's payload callback endpoint is `http://vascope.invalid/`.

**One run of all three tools.** The run used `--active --rate 300 --wapiti-minutes 90`, with ZAP at its
default 30 minutes. It took 6,346 s (106 min): katana 120 s, Nuclei 595 s, ZAP 1,901 s and Wapiti 3,726 s.
Free memory on the 8 GB machine never fell below 24%.

| Configuration | True-positive rate (%) | False-positive rate (%) | Informedness | 11-category average | LDAP | Path traversal | XPath |
|---|---|---|---|---|---|---|---|
| ZAP + Nuclei | 37.0 | 2.7 | 34.2 | 25 | 0 | 14 | 0 |
| **ZAP + Nuclei + Wapiti, one run, `--wapiti-minutes 90`** | 39.6 | 2.7 | **36.9** | 35 | 44 | 30 | 40 |
| + Wapiti, default 30-minute budget (separate run) | 37.4 | 2.7 | 34.7 | 28 | 22 | 14 | 0 |
| + standalone Wapiti, all five modules (separate run) | 42.0 | 2.8 | 39.3 | 35 | 26 | 58 | 40 |

The last two rows score a separate Wapiti run together with the ZAP + Nuclei run in the first row. The
standalone pass ran Wapiti outside VAScope with all five modules and its own crawl settings. It is not a
VAScope setting. It shows what Wapiti can still add with more time, mostly path traversal.

Held-out halves, scored by pooled informedness.

| Configuration | Odd tests | Even tests |
|---|---|---|
| ZAP + Nuclei | 35.1 | 33.4 |
| ZAP + Nuclei + Wapiti, one run | 37.8 | 36.1 |

**Time.** With 30 minutes, Wapiti covers only part of an app this size. The serial LDAP module alone
needed about 17 minutes on the Benchmark. Use `--wapiti-minutes 90` for large apps. Do not raise
`--active-minutes` instead on an 8 GB machine. With `--active-minutes 90`, ZAP filled its 2 GB heap after
45 minutes and stopped (see Experiments).

### Published comparison

| Tool | Pooled informedness |
|---|---|
| Burp Suite Pro (Thota & Vemula 2024) | 35.1 |
| ZAP (same study) | 27.1 |
| Acunetix (same study) | 20.3 |
| ZAP, OWASP published scorecard (2016) | 17.2 |

In one run with `--wapiti-minutes 90`, VAScope scores 36.9, above Burp's 35.1. With every budget at its
default, it scores 34.7 (from separate runs), just below Burp. Thota & Vemula do not give tool versions or
settings.

### Precision

Test-level agreement in the ZAP + Nuclei baseline.

| Group | Precision | Tests |
|---|---|---|
| Both tools | 100% | 331 |
| ZAP only | 93.7% | 158 |
| Nuclei only | 62.9% | 70 |
| Any | 93.6% | 559 |

High-severity alerts in the baseline.

| Alerts | Precision | Count |
|---|---|---|
| ZAP confidence Low | 65.3% | 363 |
| ZAP confidence Medium | 98.5% | 339 |
| Nuclei sqli-error-based | 90.2% | 264 |

The Nuclei template's false positives matched HSQLDB error text on safe tests.

Wapiti alerts in the one-run configuration.

| Alerts | Precision | Count |
|---|---|---|
| SQL injection, confirmed | 100% | 283 |
| XPath, confirmed | 100% | 12 |
| Path traversal, confirmed | 100% | 16 |
| LDAP, heuristic | 6.5% | 337 |
| Path traversal, heuristic | 26.7% | 165 |

VAScope marks Wapiti's heuristic alerts *low* (`ต่ำ`) and excludes them from corroboration. These are LDAP
findings based on page-hash comparison and “Possible …” file errors. VAScope drops them when Wapiti
confirms another injection on the same URL and parameter. Other findings get *high* confidence when
two tools agree or ZAP confidence is Medium or higher, and *needs review* otherwise.

### Experiments

- **Headers and cookies.** Enabling these input vectors took ZAP from 27.3 to 32.9 pooled and ZAP + Nuclei
  from 30.7 to 34.4 in 30-minute runs. ZAP leaves them off by default. VAScope turns them on.
- **Longer scan.** A 67-minute ZAP active scan gave ZAP 34.1 and ZAP + Nuclei 34.8. Only SQL injection
  improved, from 71% to 82% found, with false positives rising from 2% to 8%. The default stays 30 minutes.
- **90-minute ZAP scan.** With `--active-minutes 90`, ZAP reached 99% of its 2 GB heap after 45 minutes
  and stopped, and VAScope marked the stage failed. The heap is a quarter of RAM, so long ZAP scans of
  large apps need more than 8 GB. `--wapiti-minutes` gives Wapiti more time without lengthening ZAP.
- **HIGH attack strength.** ZAP fell from 33.1 to 27.7 pooled and SQL injection from 69 to 41. More payloads
  per parameter used up the 30 minutes before ZAP could cover everything. VAScope leaves HIGH off.
- **Beta and alpha rules.** In a long run, NoSQL injection was 18.5% precise. Source Code Disclosure File
  Inclusion raised 968 alerts at 0% precision. VAScope does not install them, and `--update` refreshes
  only add-ons already installed.
- **Heap.** With a 1.5 GB heap, ZAP reached 97% heap on about 10,000 endpoints, stopped and wrote a report
  with 0 alerts. VAScope now sets the heap to a quarter of RAM (1.5–4 GB) and fails the stage when the
  report contains `stoppingInsight`.
- **LDAP and XPath rules.** ZAP ran both rules to completion at about 85,000 requests each and raised no
  alerts. The gap is in the rules. Wapiti covers part of it.
- **Mac sleep.** ZAP's timers use wall time, so sleep cut a scan short. `scan.sh` uses `caffeinate` to
  keep the Mac awake during a scan.

## All stages: OWASP Juice Shop 20.5.0

Every stage was run once, against Juice Shop on 127.0.0.1 and its source tree, with `--active`:

| Run | Tier A found |
|---|---|
| Dependencies, secrets and web (ZAP, Nuclei), before SAST was added | 6 / 16 (38%) |
| + SAST (Semgrep CE + opengrep-rules) | 9 / 16 (56%) |
| + VAScope's directory-listing Nuclei template, all stages in one run | **10 / 16 (62%)** |
| + Wapiti, all stages in one run (current code) | **10 / 16 (62%)** |

The current run took 25.7 minutes, down from 56 before Nuclei stopped scanning the app's port a second
time. Nuclei's main pass took 1,214 s: about 10,000 templates against one site at the default `--rate 50`,
so it is bound by the request rate (150 s at `--rate 300` on the OWASP Benchmark). ZAP took 184 s. Wapiti
took 6 s: without a browser it sees one parameterized URL in this Angular app, and found the SQL injection
there.

**No single tool finds more than 4 of the 16.** Together they find 10, because each one sees a different
part of the application:

| Vulnerability | Found by | Why that tool |
|---|---|---|
| SQL injection, product search | ZAP, Nuclei, Wapiti, opengrep | a GET parameter: every approach reaches it |
| SQL injection, login (JSON body) | opengrep | the crawlers never send a JSON login body |
| Reflected XSS, order tracking | opengrep | rendered by Angular in the browser; no browser crawl ran |
| Open redirect (allowlist checked with `includes()`) | opengrep | needs a crafted bypass URL |
| Directory listing on `/ftp` | Nuclei (VAScope template) | ZAP has no rule for Express `serve-index` |
| Prometheus metrics without auth | Nuclei | an exposure template |
| Stack traces in error responses | ZAP | passive check on every response |
| Vulnerable libraries: sanitize-html, express-jwt, jsonwebtoken, notevil | Trivy and Grype | lock file and installed packages |

Missed, and what would close the gap:

| Vulnerability | Why it was missed |
|---|---|
| DOM XSS in the search box | ZAP's DOM XSS rule missed it even with Chrome and the AJAX spider (see notes) |
| Null-byte bypass on `/ftp` | needs a hand-crafted request |
| Directory listings on `/support/logs` and `/infrastructure` | nothing links to them, and common wordlists do not contain these paths |
| XXE through file upload | scanners do not upload files |
| Test credentials in the frontend bundle | a plain password with no secret pattern around it |

Notes, so the numbers can be checked:

- **Reflected XSS** is counted because opengrep flags the exact sink, `bypassSecurityTrustHtml` with the
  order id interpolated (`track-result.component.ts:49`). The rule labels it CWE-116 (output encoding), so
  the scorer counts CWE-116 as part of the XSS family. Counting the CWE-79 label only, the result would be
  9 of 16.
- **Open redirect:** opengrep flags the redirect itself (`routes/redirect.ts:18`). The flawed allowlist
  check it relies on is in `lib/insecurity.ts:136`.
- **The directory-listing template was written after the first run showed the gap.** It is generic:
  it recognizes the index pages of Apache, nginx, IIS, Tomcat, Jetty, Python and Express.
- **Browser crawl.** ZAP's AJAX spider ran with Chrome 159 and the ChromeDriver bundled in ZAP. It raised
  the URLs with ZAP alerts from 252 to 401 and added two Medium header and session alerts, but no Tier A
  vulnerability. It also added 7.5 minutes (ZAP took 629 s instead of 184 s). Run alone for 10 minutes,
  ZAP's DOM XSS rule did not find the search-box DOM XSS either. VAScope does not run either one.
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
For the DAST baseline, pass only `zap.json` and `nuclei.jsonl` to the results and precision scripts.
Both scripts also read `wapiti.json`. The precision script takes it as an optional fourth argument
and reports Wapiti alert precision by class and confidence.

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
./scan.sh --target https://localhost:8443/benchmark/ --auth-ref "local lab" --only web --active --rate 300 \
  --wapiti-minutes 90 --openapi subset.json --out out/owasp-dast
python3 benchmark/owasp_results.py bench/BenchmarkJava/expectedresults-1.2.csv \
  out/owasp-dast/zap.json out/owasp-dast/nuclei.jsonl out/owasp-dast/wapiti.json > dast.csv
python3 benchmark/owasp_score.py "VAScope DAST=dast.csv"                  # headline score in the pooled column
python3 benchmark/owasp_precision.py bench/BenchmarkJava/expectedresults-1.2.csv \
  out/owasp-dast/zap.json out/owasp-dast/nuclei.jsonl out/owasp-dast/wapiti.json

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
