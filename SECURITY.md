# Security policy

## Reporting a vulnerability in VAScope

Please report it privately through **Security → Report a vulnerability** on this repository, not in a public issue.
Include the version or commit, what you ran, and what happened. You should get a first reply within a week.

Of particular interest:

- a way for a raw secret, token or `--header` value to reach the output folder or the report
- a way for scan data (targets, CVE lists, findings) to leave the machine
- formula or content injection in the generated workbook
- a way for remote scanning to start without `--auth-ref`, or for attack payloads to be sent without `--active`

## Vulnerabilities in the scanners

VAScope runs third-party scanners (Trivy, Grype, ZAP, Nuclei and others). Report problems in those tools to their own projects.

## Using VAScope

Scan only systems you own or have written permission to test.
