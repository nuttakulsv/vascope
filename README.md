# VAScope

**Open-source vulnerability assessment that combines scanners, cross-checks their findings where possible and produces an audit-ready Excel report.**

[![CI](https://github.com/nuttakulsv/vascope/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/vascope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776ab.svg)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)

[ภาษาไทย](README.th.md)

Commercial VA suites are expensive, and a single scanner, however good, misses things and reports things that are not there. VAScope combines maintained open-source scanners, cross-checks findings in categories with complementary scanners, merges their output into one list, ranks it by real-world exploit data, and writes a report a client or auditor can read.

![VAScope pipeline](docs/pipeline.svg)

## Highlights

- **Cross-checked findings.** Trivy ⇄ Grype for dependencies, Gitleaks ⇄ TruffleHog for secrets, ZAP, Nuclei and Wapiti for web and APIs. Wapiti's heuristic findings have *low* confidence (`ต่ำ`) and are excluded from corroboration. Confidence is *high* when two or more tools agree or ZAP's confidence is Medium or higher. Other findings are marked *needs review*. Review status starts as unconfirmed and is set by the reviewer.
- **Measured, not claimed.** Detection rates on OWASP Benchmark and OWASP Juice Shop are published with the scripts that produce them, next to the published numbers for commercial tools: see [BENCHMARK.md](BENCHMARK.md). Tools that did not improve the measured result were left out.
- **Ranked by what attackers actually use.** VAScope includes CVSS and [EPSS](https://www.first.org/epss/) scores when available and flags CVEs in the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog. Missing scores stay blank. CISA KEV entries sort to the top, followed by severity, then EPSS.
- **OWASP Top 10 and end-of-life checks.** Every finding is mapped to its OWASP Top 10:2025 category from its CWE, using OWASP's own mapping, and the summary counts findings by category. Frameworks, runtimes and base images whose vendor has stopped security patches, or will within two years, are reported from [endoflife.date](https://endoflife.date) data.
- **Retests.** `--previous` compares a scan with the earlier report: each finding is still found, new, fixed, or not checked this round, and the reviewer's verdicts carry over.
- **Single-page apps and APIs are covered too.** Routes are pulled out of JavaScript bundles, including template literals, and fed to ZAP. An OpenAPI or Swagger spec (`--openapi`) gives ZAP every documented operation, and `--header` scans behind a login.
- **Safe by default.**
  - No attack payloads unless you pass `--active`.
  - Remote scans refuse to start without an authorization reference, and that reference is printed in the report.
  - Crawled and JS-extracted URLs are cut down to the authorized origins before anything active or authenticated touches them.
  - Nuclei disables out-of-band callbacks, and Wapiti's payload callback endpoint is set to `http://vascope.invalid/`, so neither sends callbacks to third-party servers.
- **Secret filtering.** VAScope removes raw secret values from Gitleaks and TruffleHog findings, drops matched SAST source text and masks selected Nuclei evidence. A canary self-test checks these filters. Treat scan artifacts as sensitive.
- **Client data stays local.** The EPSS, KEV and endoflife.date data are downloaded whole and cached, so your client's CVE and software lists are never sent to anyone.
- **Reproducible.** The report records every tool's version, its vulnerability database date, a staleness warning, the run status of each stage and the scan window.
- **Hard to break.**
  - Every tool runs under a watchdog with its own process group and deadline.
  - Sanitized scanner JSON and metadata are written through temporary files and atomically replaced.
  - If one tool fails, the run continues and the report records the failure.
  - Spreadsheet cells are protected against formula injection.

## What it scans

| Layer | Primary | Cross-check | What goes in the report |
|---|---|---|---|
| Dependencies (npm, pnpm, yarn, Maven, Gradle, PyPI, Go, jars, …) | Trivy | Grype (on a Syft SBOM) | CVE/GHSA, installed and fixed version, CVSS, EPSS, KEV |
| Leaked secrets | Gitleaks | TruffleHog | rule, file and line, never the secret itself |
| End-of-life versions (frameworks, runtimes, base images) | endoflife.date data on the Syft SBOM, Dockerfile and compose images, `.nvmrc`, `.node-version`, `.python-version` | – | support cycle, end date, newer cycle to move to |
| Infrastructure as code (Dockerfile, Kubernetes, Terraform) | Trivy | – | misconfiguration ID, file, fix |
| Your own source code (SAST) | opengrep with intra-file taint analysis and VAScope's own Java rules; Semgrep CE as fallback (see [SAST rules](#sast-rules)) | – | rule, CWE, file and line, never the code itself |
| Web and API | ZAP (spider, JS routes, OpenAPI, passive scan; active scan with `--active`) | Nuclei (CVE, exposure, directory-listing and misconfiguration templates; with `--active`, DAST on discovered URLs with query strings and eligible OpenAPI specs); Wapiti (SQL/XPath, path traversal and LDAP injection tests with `--active`) | CWE, URL, parameter, evidence |
| Network | naabu + Nmap (service versions) | Nuclei network templates | open ports and services, exposed products |
| TLS | testssl.sh | – | protocol, cipher and certificate issues |

VAScope's custom Nuclei templates cover up to 2,000 site roots, discovered URLs and parent directories combined.

The end-of-life check sees what is in the source tree. It does not see the Java version a server runs, which `pom.xml` does not pin to a vendor, or a server's operating system. Scan the deployed image or build output with `--code` to include those packages. Short-lived cycles such as Spring Boot's are reported only when a newer cycle is supported longer, so the newest release is never flagged.

## Quick start

macOS with [Homebrew](https://brew.sh):

```bash
git clone https://github.com/nuttakulsv/vascope.git && cd vascope
brew bundle                                    # scanners, from the Brewfile
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
python3.12 -m venv cache/wapiti && cache/wapiti/bin/pip install wapiti3==3.3.8   # active web scans only
./scan.sh --update                             # vulnerability databases, templates, ZAP add-ons
./scan.sh --check                              # every tool, its version and database date
./scan.sh --code ~/src/my-app                  # first scan: dependencies, config, secrets
open out/*/report.xlsx
```

**Linux:**
- Install the required scanners from their official distributions, including Nmap and the selected SAST engine.
- Point `ZAP_BIN` at your `zap.sh`.
- The pipeline itself needs only Bash, Python 3.9+ and `openpyxl`.

Wapiti needs Python 3.12 or newer. Use the venv setup above on macOS or Linux. Wapiti runs after ZAP
when you pass `--active`.
VAScope looks for Wapiti on `PATH`, then in `cache/wapiti/bin/wapiti`. Set `VASCOPE_WAPITI` to select a
different executable; an invalid override stops the run with an error.

## Usage

```bash
# Source code: dependencies (lock files and installed packages), IaC config, secrets, SAST
./scan.sh --code ./app

# A running site: discovery, ports and services, crawl, Nuclei, ZAP passive scan, TLS
./scan.sh --target https://staging.example.com --auth-ref "PO-2026-001"

# Add active testing: ZAP active scan, Nuclei DAST and Wapiti (sends attack payloads)
./scan.sh --scope scope.txt --auth-ref "PO-2026-001" --active

# An API behind a login (NestJS @nestjs/swagger, Spring springdoc, …)
./scan.sh --target https://api.example.com --auth-ref "PO-2026-001" \
  --openapi https://api.example.com/api-json --header "Authorization: Bearer $TOKEN" --active

# Everything in one report, or only some stages
./scan.sh --code ./app --target https://staging.example.com --auth-ref "PO-2026-001" --only web,secrets

# Retest after fixes: same scope, compared with the earlier report
./scan.sh --code ./app --target https://staging.example.com --auth-ref "PO-2026-001" \
  --previous out/20261219T120000Z/report.xlsx

# Rebuild the report from an earlier run's raw output (fresh EPSS/KEV data)
# This overwrites report.xlsx: review a copy, not the original
.venv/bin/python report.py out/20261219T120000Z [--previous earlier/report.xlsx]
```

| Option | Meaning |
|---|---|
| `--code DIR` | local source tree, release or build output |
| `--target URL` / `--scope FILE` | hosts or URLs in scope (repeatable / one per line) |
| `--auth-ref TEXT` | your written authorization reference; required for any target |
| `--active` | also send attack payloads (ZAP active scan, Nuclei DAST, Wapiti) |
| `--active-minutes N` | ZAP active-scan time limit in minutes (default 30, range 5 to 1,440). Also sets the Nuclei OpenAPI timeout (minimum 60 minutes) and the Wapiti budget unless `--wapiti-minutes` is given. |
| `--wapiti-minutes N` | Wapiti budget in minutes (range 5 to 1,440), split across live targets (minimum 5 minutes per target). For each target, Wapiti uses a tenth for crawling and splits the rest evenly across three modules. Large apps need more than 30, for example `--wapiti-minutes 90`. ZAP keeps `--active-minutes`: a 90-minute ZAP scan of the OWASP Benchmark filled its heap on an 8 GB machine. |
| `--rate N` | Nuclei requests per second (default 50, range 1 to 1000). Higher rates are for lab or staging targets. Keep the default on client production systems unless the owner agrees. |
| `--openapi URL\|FILE` | import an OpenAPI/Swagger spec into ZAP. With `--active`, VAScope builds one scoped OpenAPI 3 JSON spec for Nuclei DAST and Wapiti. The spec needs in-scope servers and no server URL variables, external references, callbacks or links. A remote spec must also be on an authorized origin. Wapiti uses the spec for the first live target. |
| `--header "Name: value"` | repeatable command-line argument (e.g. a bearer token or cookie). Katana, Nuclei and Wapiti read the headers from a temporary file. ZAP receives only the first header via its environment, scoped to the first live target's hostname. |
| `--previous XLSX` | earlier `report.xlsx` of the same scope. A finding counts as fixed only when a tool that found it ran successfully this round over the same scope: a web host and port that answered this round; for a port, a host where Nmap found an open port after a completed naabu sweep; at least the earlier round's `--active` and login coverage (recorded in the report); and for end-of-life findings the SBOM, every Dockerfile and version file read in full, and a version of that product it could compare. Products it could not compare, such as `ubuntu:latest` or a version older than every cycle endoflife.date lists, are named on the summary sheet for a reviewer to check. A `FROM` built from a variable takes the default of an `ARG` declared before the first `FROM`; with none, or with a form such as `${NODE:-20}`, the image counts as unchecked. Anything else is "not checked this round". Statuses confirmed, false positive and risk accepted carry over when the advisories match. |
| `--only LIST` | subset of `trivy,grype,secrets,sast,network,web,tls` |
| `--out DIR` | empty output folder (default `out/<UTC time>`) |
| `--check` / `--update` / `--self-test` | tool check, database refresh, built-in safety tests |

Exit code: `0` complete, `2` finished with a stage that failed or timed out (the report still lists everything else), `1` usage or setup error.

## The report

`report.xlsx` has two sheets, three with `--previous`. Labels are in Thai, the language of the original users. Scanner-supplied content is generally in English, and VAScope generates additional titles, evidence, descriptions and remediation advice in Thai.

- **Summary:**
  - Targets, authorization reference, source path and scan window
  - Severity × category counts, built from live formulas so they update as reviewers edit the list
  - Needs-review count and CISA KEV count
  - Counts by OWASP Top 10:2025 category and severity
  - Each tool with its version, database date and run status
  - A legend
- **Findings:** one row per finding, most urgent first. Severity is colored, filters are on, and the header and key columns stay in view. Columns:
  - Basics: number, severity, category, title, affected asset, description, evidence, remediation
  - Identifiers and scores: CVE/advisory, CWE, OWASP Top 10:2025 category, CVSS, EPSS, CISA KEV
  - Review: tools that found it, confidence (low for Wapiti's heuristic findings based on response changes, high if two or more tools agree or ZAP confidence is Medium or higher, needs review otherwise), and a status dropdown (unconfirmed, confirmed, false positive, fixed, risk accepted). Low-confidence findings are included in the needs-review count.
  - References
- **Retest** (with `--previous`): every finding of both rounds as still found, new, fixed, or not checked this round, with its earlier status. The summary counts each.

The OWASP category comes from the CWE. Vulnerable and end-of-life components count as A03 (software supply chain), misconfigurations without a CWE as A02 and TLS findings as A04. Scanners only partly cover A01 (role-based access control, IDOR), A06, A09 and A10: an OWASP Top 10 test for a client still needs manual checks there.

The SBOM (`sbom.cdx.json`, CycloneDX) stays in the output folder for Dependency-Track or a later rebuild.

Download a real one: **[docs/sample-report.xlsx](docs/sample-report.xlsx)**. It comes from a scan of OWASP Juice Shop, an application built to be insecure.

## Benchmarks

Measured against known answers, next to published numbers for commercial tools. The scripts in `benchmark/`
reproduce VAScope's scores, test-level agreement, alert precision and Juice Shop coverage from the scanner
outputs. Published third-party figures come from the cited sources. Method, per-category tables and caveats
are in **[BENCHMARK.md](BENCHMARK.md)**.

| Test | VAScope | Published reference |
|---|---|---|
| OWASP Benchmark, source code (SAST, Youden index) | **75** (77 on the half the rules were not tuned on) | commercial SAST in OWASP's scorecards: 17 to 33 (2016). Vendor-run in 2026, not checked by us: Snyk Code 72, CodeQL 62 |
| OWASP Benchmark, running app (DAST, pooled informedness) | **36.9** in one run of ZAP, Nuclei and Wapiti with `--wapiti-minutes 90`; 34.2 with ZAP + Nuclei alone | Burp Suite Pro 35.1, ZAP 27.1, Acunetix 20.3 (Thota & Vemula, 2024) |
| OWASP Juice Shop 20.5.0, vulnerabilities a scanner should find | **10 of 16** | no single tool inside VAScope finds more than 4 |

Where it is strong and where it is not:
- **SQL injection.** ZAP and Nuclei together found 90% of the Benchmark's real SQL injection tests. Burp Suite Pro found 69% in a 2024 study.
- **Weak crypto, hashing and randomness in code:** found with no false positives.
- **Injection flaws in code:** intra-file taint analysis reduces false positives by following user input through helper functions in the same file. Some safe sinks are still flagged, especially with Semgrep CE.
- **LDAP, path traversal and XPath over HTTP.** ZAP + Nuclei found no LDAP or XPath injection. Adding Wapiti with `--wapiti-minutes 90` raised the scores to 44 for LDAP, 30 for path traversal and 40 for XPath. Wapiti's LDAP and possible path traversal findings are low-confidence guesses.

Juice Shop run: `--code` on the release plus `--target http://127.0.0.1:3000 --active`, 26 minutes on a laptop (Apple silicon, 8 GB RAM), most of it Nuclei at the default `--rate 50`:

| | Result |
|---|---|
| Dependencies | 117 unique; Trivy 116, Grype 112, **111 found by both** after CVE ⇄ GHSA alias matching |
| Code (SAST) | 53 findings, including both SQL injections at the exact lines Juice Shop marks as vulnerable |
| Web | SQL injection in `/rest/products/search?q=` found by ZAP, Nuclei DAST, Wapiti and SAST; directory listing on `/ftp`; metrics without auth |
| Endpoints discovered | 165 in scope, most of them pulled from the Angular bundle, which a plain crawler cannot see |
| Secrets | 114 (Juice Shop ships deliberate keys and JWTs; the count varies with the JWTs in its own `logs/`), raw secret fields removed from secret findings |
| IaC | 24 Terraform misconfigurations from its `codefixes/` exercises |

## Framework coverage

| Stack | Dependencies | Secrets / config | Running app |
|---|---|---|---|
| Next.js, React | ✅ lock files and `node_modules` | ✅ | ✅ crawl + JS bundle routes; Nuclei has Next.js CVE templates (e.g. CVE-2025-29927) |
| NestJS, Express | ✅ | ✅ | ✅ with `--openapi` (`/api-json`) and `--header` for protected routes |
| Spring Boot (Java) | ✅ built jar/war (most complete), `pom.xml`, Gradle lock files | ✅ | ✅ with `--openapi` (`/v3/api-docs`); about 100 Spring templates incl. Actuator exposure and Spring4Shell |

**For Java, pass `--code` a directory containing the built JAR or WAR**, such as `target/`, or an extracted application filesystem. A built artifact can give more complete dependency coverage than `pom.xml` alone.

## SAST rules

**Engine.** VAScope runs [opengrep](https://github.com/opengrep/opengrep) (LGPL-2.1, a semgrep fork with no
telemetry) with `--taint-intrafile`. This follows user input through helper functions in the same file,
which is what lifts the OWASP Benchmark score from 51 to 75 ([BENCHMARK.md](BENCHMARK.md)). opengrep is not
in Homebrew. Download the release binary, check its signature, and put it on your `PATH` or at
`cache/opengrep/opengrep`:

```bash
mkdir -p cache/opengrep-dl && cd cache/opengrep-dl
gh release download v2.2.0 --repo opengrep/opengrep --pattern 'opengrep_osx_arm64*'   # pick your platform
cosign verify-blob opengrep_osx_arm64 --certificate opengrep_osx_arm64.cert --signature opengrep_osx_arm64.sig \
  --certificate-identity-regexp '^https://github.com/opengrep/opengrep/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cd ../.. && mkdir -p cache/opengrep && cp cache/opengrep-dl/opengrep_osx_arm64 cache/opengrep/opengrep
chmod 755 cache/opengrep/opengrep
./scan.sh --check    # shows "semgrep: opengrep 2.2.0 (rules: VAScope, ...)"
```

Set `VASCOPE_OPENGREP` to select an executable explicitly. An invalid override causes a setup error.
Otherwise VAScope checks `PATH`, then `cache/opengrep/opengrep`, then falls back to Semgrep CE
(`brew install semgrep`). The same rules on Semgrep CE score 51,
because Semgrep CE analyses one function at a time.

**Rules.** VAScope ships its own taint rules for Java in [`rules/java`](rules/java) (MIT, like the rest of
VAScope). They cover SQL, OS command, LDAP and XPath injection, XSS, path traversal, trust boundary, cookies,
and weak crypto, hash and random. For additional checks, put a third-party rule pack in
`cache/opengrep-rules`, or point `VASCOPE_SAST_RULES` at it. The third-party pack covers other languages
and additional Java CWEs (XXE, deserialization, SSRF and so on). VAScope drops third-party Java findings
whose CWEs overlap with its own rules.

| Rule pack | License | Use it for |
|---|---|---|
| VAScope rules (`rules/`, Java) | MIT | anything, including paid assessments |
| [opengrep-rules](https://github.com/opengrep/opengrep-rules) (other languages and additional Java CWEs; measured in [BENCHMARK.md](BENCHMARK.md)) | LGPL-2.1 **with the Commons Clause** | internal and non-commercial use. The Commons Clause forbids selling a product or service whose value comes substantially from the rules: ask your lawyer before using it in paid assessments |
| [Semgrep registry rules](https://github.com/semgrep/semgrep-rules) | Semgrep Rules License v1.0 | internal use only; no redistribution and no use in a service for others |
| Rules you write yourself | yours | anything |

```bash
git clone --depth 1 https://github.com/opengrep/opengrep-rules cache/opengrep-rules   # after reading its license
./cache/opengrep/opengrep scan --test rules/java                                       # VAScope rules' unit tests (cached executable)
```

The report keeps the rule, CWE, file and line. The matched source lines and the rule's message, which can quote code such as a hard-coded password, are never copied.

## Keeping up with new CVEs

You do not change code when a CVE is published. You refresh data:

| Source | Refreshed by | Upstream cadence |
|---|---|---|
| Trivy DB (+ Java DB) | `./scan.sh --update` | every few hours |
| Grype DB | `./scan.sh --update` | daily |
| Nuclei templates | `./scan.sh --update` | weekly releases |
| ZAP add-ons and rules | `./scan.sh --update` | occasional |
| EPSS, CISA KEV, endoflife.date | automatic, cached for 24 h | daily; end-of-life dates as vendors announce them |

If a database is more than 3 days old, a warning is printed and the report shows `DB … เก่า N วัน` ("N days old"). Schedule the refresh, for example with cron:

```cron
0 7 * * * cd /path/to/vascope && ./scan.sh --update >> "$HOME/vascope-update.log" 2>&1
```

A report is correct for the day it was produced. To know when a *new* CVE hits a system you already scanned, rescan on a schedule or feed the SBOM to Dependency-Track (see the roadmap).

## Compared with commercial tools

| Area | VAScope | Commercial reference | Honest gap |
|---|---|---|---|
| Dependencies | Trivy + Grype, cross-checked | Snyk, Black Duck | public advisories only; they add advisories from their own research |
| Source code | opengrep with intra-file taint + VAScope's own Java rules (OWASP Benchmark 75) | Snyk Code, Checkmarx, CodeQL | above the published commercial scorecards (17 to 33) and the vendor-run Snyk Code (72) and CodeQL (62); own rules for Java only, other languages use a third-party pack |
| Web and API | ZAP + Nuclei + Wapiti, JS routes, OpenAPI, auth header (OWASP Benchmark 36.9 with `--wapiti-minutes 90`, 34.2 with ZAP + Nuclei alone) | Burp Suite Pro (35.1 in a 2024 study), Invicti | no DOM XSS (ZAP's AJAX spider and DOM XSS rule missed it on Juice Shop, see BENCHMARK.md), multi-step login flows or business-logic testing |
| Network | Nmap + Nuclei | Nessus, Qualys | no credentialed host checks yet; fewer service CVE checks |
| Secrets | Gitleaks + TruffleHog | GitGuardian | no live key validation (kept off so a scan never contacts third parties) |
| Reporting | Excel with evidence, prioritization, review status | built-in report designers | one format (xlsx) |

Have a commercial license or trial? Score its export with the same scripts, or diff it against a VAScope run
of the same target (found by both, VAScope only, the other tool only). `benchmark/compare.py` reads Burp
Suite XML, Nessus `.nessus`, Snyk JSON and SARIF (CodeQL, Snyk Code, Checkmarx, Veracode, SonarQube and
others): see [Compare a commercial tool yourself](BENCHMARK.md#compare-a-commercial-tool-yourself).

## Roadmap

- Credentialed network scanning with Greenbone/OpenVAS
- Scripted login flows for ZAP, beyond a static header
- Faster Nuclei runs by selecting templates from detected technology
- DefectDojo and Dependency-Track export for tracking and continuous monitoring
- English report labels

## Responsible use

Only scan systems you own or have **written permission** to test. `--auth-ref` exists so that the authorization behind every scan travels with its report. Active mode sends real attack payloads: point it at staging, and tell the system owner when you run it. A VA scan is not a penetration test, and its results hold for the day of the scan.

## License

The VAScope code (`scan.sh`, `report.py`) is under the [MIT License](LICENSE). Each scanner keeps its own license, and you install the scanners yourself. Licenses to check when redistributing or selling a service:

- TruffleHog is AGPL-3.0.
- Wapiti is GPL-2.0 and runs as a separate program.
- Nmap is under the NPSL. Embedding it in a commercial product needs an OEM license.
- The SAST rule pack is a separate choice with its own license; see [SAST rules](#sast-rules).
