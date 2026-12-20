# VAScope

**Open-source vulnerability assessment that cross-checks every finding with a second scanner and hands you an audit-ready Excel report.**

[![CI](https://github.com/nuttakulsv/vascope/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/vascope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776ab.svg)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)

[ภาษาไทย](README.th.md)

Commercial VA suites are expensive, and a single scanner, however good, misses things and reports things that are not there. VAScope does not write yet another scanning engine. It runs the best maintained open-source scanners **in pairs**, merges their output into one list, marks what two tools agree on, ranks it by real-world exploit data, and writes a report a client or auditor can read.

![VAScope pipeline](docs/pipeline.svg)

## Highlights

- **Two tools per category.** Trivy ⇄ Grype for dependencies, Gitleaks ⇄ TruffleHog for secrets, ZAP ⇄ Nuclei for web and APIs. A finding seen by both is marked *confirmed*; a finding seen by one is marked *needs review*, so reviewers know where to spend their time.
- **Measured, not claimed.** Detection rates on OWASP Benchmark and OWASP Juice Shop are published with the scripts that produce them, next to the published numbers for commercial tools: see [BENCHMARK.md](BENCHMARK.md). Tools that did not improve the measured result were left out.
- **Ranked by what attackers actually use.** Every CVE gets its CVSS score, its [EPSS](https://www.first.org/epss/) exploit probability and a [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) flag. CISA KEV entries sort to the top, followed by severity, then EPSS.
- **Single-page apps and APIs are covered too.** Routes are pulled out of JavaScript bundles, including template literals, and fed to ZAP. An OpenAPI or Swagger spec (`--openapi`) gives ZAP every documented operation, and `--header` scans behind a login.
- **Safe by default.**
  - No attack payloads unless you pass `--active`.
  - Remote scans refuse to start without an authorization reference, and that reference is printed in the report.
  - Crawled and JS-extracted URLs are cut down to the authorized origins before anything active or authenticated touches them.
  - Nuclei runs without out-of-band callbacks to third-party servers.
- **Secrets stay secret.** Scanner output is copied through an allowlist, so raw keys, passwords and tokens never reach the output folder or the report. A self-test proves this with a canary.
- **Client data stays local.** The EPSS and KEV feeds are downloaded whole and cached, so your client's CVE list is never sent to anyone.
- **Reproducible.** The report records every tool's version, its vulnerability database date, a staleness warning, the run status of each stage and the scan window.
- **Hard to break.**
  - Every tool runs under a watchdog with its own process group and deadline.
  - Outputs are written atomically.
  - If one tool fails, the run continues and the report records the failure.
  - Spreadsheet cells are protected against formula injection.

## What it scans

| Layer | Primary | Cross-check | What goes in the report |
|---|---|---|---|
| Dependencies (npm, pnpm, yarn, Maven, Gradle, PyPI, Go, jars, …) | Trivy | Grype (on a Syft SBOM) | CVE/GHSA, installed and fixed version, CVSS, EPSS, KEV |
| Leaked secrets | Gitleaks | TruffleHog | rule, file and line, never the secret itself |
| Infrastructure as code (Dockerfile, Kubernetes, Terraform) | Trivy | – | misconfiguration ID, file, fix |
| Your own source code (SAST) | opengrep with intra-file taint analysis and VAScope's own Java rules; Semgrep CE as fallback (see [SAST rules](#sast-rules)) | – | rule, CWE, file and line, never the code itself |
| Web and API | ZAP (spider, JS routes, OpenAPI, passive scan; active scan with `--active`) | Nuclei (CVE, exposure, directory-listing and misconfiguration templates; DAST on crawled URLs and on every OpenAPI operation with `--active`) | CWE, URL, parameter, evidence |
| Network | naabu + Nmap (service versions) | Nuclei network templates | open ports and services, exposed products |
| TLS | testssl.sh | – | protocol, cipher and certificate issues |

## Quick start

macOS with [Homebrew](https://brew.sh):

```bash
git clone https://github.com/nuttakulsv/vascope.git && cd vascope
brew bundle                                    # scanners, from the Brewfile
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./scan.sh --update                             # vulnerability databases, templates, ZAP add-ons
./scan.sh --check                              # every tool, its version and database date
./scan.sh --code ~/src/my-app                  # first scan: dependencies, config, secrets
open out/*/report.xlsx
```

**Linux:**
- Install the same tools from their official releases. All except ZAP and testssl.sh are single Go binaries.
- Point `ZAP_BIN` at your `zap.sh`.
- The pipeline itself needs only Bash, Python 3.9+ and `openpyxl`.

## Usage

```bash
# Source code: dependencies (lock files and installed packages), IaC config, secrets, SAST
./scan.sh --code ./app

# A running site: discovery, ports and services, crawl, Nuclei, ZAP passive scan, TLS
./scan.sh --target https://staging.example.com --auth-ref "PO-2026-001"

# Add active testing: ZAP active scan and Nuclei DAST (sends attack payloads)
./scan.sh --scope scope.txt --auth-ref "PO-2026-001" --active

# An API behind a login (NestJS @nestjs/swagger, Spring springdoc, …)
./scan.sh --target https://api.example.com --auth-ref "PO-2026-001" \
  --openapi https://api.example.com/api-json --header "Authorization: Bearer $TOKEN" --active

# Everything in one report, or only some stages
./scan.sh --code ./app --target https://staging.example.com --auth-ref "PO-2026-001" --only web,secrets

# Rebuild the report from an earlier run's raw output (fresh EPSS/KEV data)
# This overwrites report.xlsx: review a copy, not the original
.venv/bin/python report.py out/20261219T120000Z
```

| Option | Meaning |
|---|---|
| `--code DIR` | local source tree, release or build output |
| `--target URL` / `--scope FILE` | hosts or URLs in scope (repeatable / one per line) |
| `--auth-ref TEXT` | your written authorization reference; required for any target |
| `--active` | also send attack payloads (ZAP active scan, Nuclei DAST) |
| `--active-minutes N` | time limit for the ZAP active scan (default 30); large apps and APIs need more |
| `--rate N` | Nuclei requests per second (default 50, range 1 to 1000). Higher rates are for lab or staging targets. Keep the default on client production systems unless the owner agrees. |
| `--openapi URL\|FILE` | import every operation of an OpenAPI/Swagger spec into ZAP; with `--active`, Nuclei DAST also tests every operation of an OpenAPI 3 JSON spec whose servers are all in scope |
| `--header "Name: value"` | send a header (such as a bearer token or cookie) to the authorized sites only; kept off the command line and out of every output |
| `--only LIST` | subset of `trivy,grype,secrets,sast,network,web,tls` |
| `--out DIR` | empty output folder (default `out/<UTC time>`) |
| `--check` / `--update` / `--self-test` | tool check, database refresh, built-in safety tests |

Exit code: `0` complete, `2` finished with a stage that failed or timed out (the report still lists everything else), `1` usage or setup error.

## The report

`report.xlsx` has two sheets. Labels are in Thai, the language of the original users; the content itself (titles, CVEs, CWEs, evidence, advice) is in English as the scanners write it.

- **Summary:**
  - Targets, authorization reference, source path and scan window
  - Severity × category counts, built from live formulas so they update as reviewers edit the list
  - Needs-review count and CISA KEV count
  - Each tool with its version, database date and run status
  - A legend
- **Findings:** one row per finding, most urgent first. Severity is colored, filters are on, and the header and key columns stay in view. Columns:
  - Basics: number, severity, category, title, affected asset, description, evidence, remediation
  - Identifiers and scores: CVE/advisory, CWE, CVSS, EPSS, CISA KEV
  - Review: tools that found it, confidence (high if two or more tools found it or ZAP confidence is Medium or higher, needs review otherwise), and a status dropdown (unconfirmed, confirmed, false positive, fixed, risk accepted)
  - References

Download a real one: **[docs/sample-report.xlsx](docs/sample-report.xlsx)**. It comes from a scan of OWASP Juice Shop, an application built to be insecure.

## Benchmarks

Measured against known answers, next to published numbers for commercial tools. Every figure can be rebuilt
with the scripts in `benchmark/`. Method, per-category tables and caveats: **[BENCHMARK.md](BENCHMARK.md)**.

| Test | VAScope | Published reference |
|---|---|---|
| OWASP Benchmark, source code (SAST, Youden index) | **75** (77 on the half the rules were not tuned on) | commercial SAST in OWASP's scorecards: 17 to 33 (2016). Vendor-run in 2026, not checked by us: Snyk Code 72, CodeQL 62 |
| OWASP Benchmark, running app (DAST, informedness) | **30.4** | Burp Suite Pro 35.1, ZAP 27.1, Acunetix 20.3 (Thota & Vemula, 2024) |
| OWASP Juice Shop 20.5.0, vulnerabilities a scanner should find | **10 of 16** | no single tool inside VAScope finds more than 4 |

Where it is strong and where it is not:
- **SQL injection:** ZAP and Nuclei together find 88% of the Benchmark's SQL injection tests; Burp Suite Pro found 69% in a 2024 study.
- **Weak crypto, hashing and randomness in code:** found with no false positives.
- **Injection flaws in code:** the SAST engine flags most sinks whether or not user input reaches them.
- **LDAP and XPath injection over HTTP:** nothing found.

Juice Shop run: `--code` on the release plus `--target http://127.0.0.1:3000 --active`, 42 minutes on a laptop (Apple silicon, 8 GB RAM):

| | Result |
|---|---|
| Dependencies | 117 unique; Trivy 116, Grype 112, **111 confirmed by both** after CVE ⇄ GHSA alias matching |
| Code (SAST) | 53 findings, including both SQL injections at the exact lines Juice Shop marks as vulnerable |
| Web | SQL injection in `/rest/products/search?q=` found by ZAP, Nuclei DAST and SAST; directory listing on `/ftp`; metrics without auth |
| Endpoints tested | 165, most of them pulled from the Angular bundle, which a plain crawler cannot see |
| Secrets | 143 (Juice Shop ships deliberate keys and JWTs), none written to disk in clear |
| IaC | 24 Terraform misconfigurations from its `codefixes/` exercises |

## Framework coverage

| Stack | Dependencies | Secrets / config | Running app |
|---|---|---|---|
| Next.js, React | ✅ lock files and `node_modules` | ✅ | ✅ crawl + JS bundle routes; Nuclei has Next.js CVE templates (e.g. CVE-2025-29927) |
| NestJS, Express | ✅ | ✅ | ✅ with `--openapi` (`/api-json`) and `--header` for protected routes |
| Spring Boot (Java) | ✅ built jar/war (most complete), `pom.xml`, Gradle lock files | ✅ | ✅ with `--openapi` (`/v3/api-docs`); about 100 Spring templates incl. Actuator exposure and Spring4Shell |

**For Java, scan the built artifact** (`target/*.jar` or the container image). A fat jar contains every transitive dependency; `pom.xml` alone lists only direct ones.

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

Without opengrep the stage falls back to Semgrep CE (`brew install semgrep`). The same rules then score 51,
because Semgrep CE analyses one function at a time.

**Rules.** VAScope ships its own taint rules for Java in [`rules/java`](rules/java) (MIT, like the rest of
VAScope). They cover SQL, OS command, LDAP and XPath injection, XSS, path traversal, trust boundary, cookies,
and weak crypto, hash and random. For additional checks, put a third-party rule pack in
`cache/opengrep-rules`, or point `VASCOPE_SAST_RULES` at it. For Java, VAScope's rules handle the CWEs
they cover, and the third-party pack still runs for the rest (XXE, deserialization, SSRF and so on).

| Rule pack | License | Use it for |
|---|---|---|
| VAScope rules (`rules/`, Java) | MIT | anything, including paid assessments |
| [opengrep-rules](https://github.com/opengrep/opengrep-rules) (other languages; measured in [BENCHMARK.md](BENCHMARK.md)) | LGPL-2.1 **with the Commons Clause** | internal and non-commercial use. The Commons Clause forbids selling a product or service whose value comes substantially from the rules: ask your lawyer before using it in paid assessments |
| [Semgrep registry rules](https://github.com/semgrep/semgrep-rules) | Semgrep Rules License v1.0 | internal use only; no redistribution and no use in a service for others |
| Rules you write yourself | yours | anything |

```bash
git clone --depth 1 https://github.com/opengrep/opengrep-rules cache/opengrep-rules   # after reading its license
opengrep scan --test rules/java                                                       # VAScope rules' unit tests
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
| EPSS, CISA KEV | automatic, cached for 24 h | daily |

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
| Web and API | ZAP + Nuclei, JS routes, OpenAPI, auth header (OWASP Benchmark 30.4) | Burp Suite Pro (35.1 in a 2024 study), Invicti | no LDAP/XPath injection, weaker path traversal, no browser crawl, no multi-step login flows or business-logic testing yet |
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

The VAScope code (`scan.sh`, `report.py`) is under the [MIT License](LICENSE). Each scanner keeps its own license, and you install the scanners yourself. Two need attention if you redistribute or sell a service:

- TruffleHog is AGPL-3.0.
- Nmap is under the NPSL. Embedding it in a commercial product needs an OEM license.
- The SAST rule pack is a separate choice with its own license; see [SAST rules](#sast-rules).
