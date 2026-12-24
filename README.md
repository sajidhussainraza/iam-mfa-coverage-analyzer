![IAM MFA Coverage Analyzer banner](assets/banner.png)

# IAM MFA Coverage Analyzer

Analyzes an identity export for MFA coverage: no MFA, weak SMS-only MFA, privileged users without MFA and stale MFA enrolment. Privileged accounts without MFA are critical findings.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: Identity and Access Management (IAM) | Topics: `iam` `mfa` `identity-security` `zero-trust` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Checks

| ID | Severity | Finding |
|---|---|---|
| MFA-01 | high | MFA is not enabled |
| MFA-02 | critical | Privileged account without MFA |
| MFA-03 | medium | SMS-only MFA (phishable) |
| MFA-04 | critical | No MFA method enrolled |
| MFA-05 | high | Console access without MFA |

Risk score per item: critical 40, high 25, medium 12, low 5, capped at 100.
Grades: critical (70+), high (40+), medium (15+), low (1+), clean (0).

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/iam-mfa-coverage-analyzer.git
cd iam-mfa-coverage-analyzer
python3 src/iam_mfa_coverage_analyzer/cli.py --demo
python3 src/iam_mfa_coverage_analyzer/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

A JSON list of items, each an object with an `id` plus the fields the checks
read. See `examples/sample.json` (one clean item, one risky item). Use
sanitized exports only - never real secrets or credentials.

## Standards mapping

- **NIST SP 800-53 IA / AC families** - Identification, authentication and access control
- **ISO/IEC 27001:2022 A.5.15-A.5.18, A.8.2-A.8.5** - Access control and identity management
- **CIS Benchmarks IAM sections** - Identity configuration checks modelled here
- **NIST SP 800-63** - Digital identity guidance

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before
every assessment. This tool makes it repeatable, testable and
evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. Outputs
support professional judgement; they do not replace a certified auditor,
assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
