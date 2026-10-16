# CloudSentinel IAM Policy Analyzer

[![CI](https://github.com/hassanali-30/CloudSentinel-IAM-Policy-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/hassanali-30/CloudSentinel-IAM-Policy-Analyzer/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

CloudSentinel is a dependency-free, offline analyzer for AWS IAM identity, resource, and trust policies. It finds high-impact permission patterns, assigns a risk score, explains the evidence, and produces actionable remediation guidance without requiring AWS credentials.

## Why CloudSentinel?

IAM policies are compact, but a single wildcard or unrestricted role-passing permission can change an account's security posture. CloudSentinel provides fast local feedback for developers, reviewers, and CI pipelines before a policy is deployed.

## Detected risks

| Rule | Severity | Detection |
|---|---|---|
| `CS001` | Critical | `Action: "*"` with `Resource: "*"` |
| `CS002` | High | Broad `Allow` using `NotAction` |
| `CS003` | High | Service-wide actions such as `s3:*` |
| `CS004` | Critical | Unrestricted `iam:PassRole` |
| `CS005` | Critical | Common privilege-escalation capabilities |
| `CS006` | Critical | Public principal without a recognized boundary condition |
| `CS007` | High | Sensitive data or mutation actions on wildcard resources |

CloudSentinel reports risky allow statements. Explicit deny statements are not treated as permission grants.

## Installation

Clone and install the package:

```bash
git clone https://github.com/hassanali-30/CloudSentinel-IAM-Policy-Analyzer.git
cd CloudSentinel-IAM-Policy-Analyzer
python -m pip install .
```

The project supports Python 3.10 and newer and has no runtime dependencies.

## Usage

Scan a policy and print a human-readable report:

```bash
cloudsentinel policy.json
```

Create machine-readable JSON:

```bash
cloudsentinel policy.json --format json --output report.json
```

Create SARIF for compatible code-scanning systems:

```bash
cloudsentinel policy.json --format sarif --output cloudsentinel.sarif
```

Fail a CI job when high or critical findings exist:

```bash
cloudsentinel policy.json --fail-on high
```

Exit codes:

- `0`: scan completed and the selected threshold was not reached
- `1`: at least one finding met the `--fail-on` threshold
- `2`: the file could not be read or the policy was invalid

You can also run the package without installing its console script:

```bash
python -m cloudsentinel examples/vulnerable-policy.json
```

## Example report

```text
CloudSentinel IAM Policy Report
Risk: CRITICAL (60/100)
Statements: 2 | Findings: 2

[CRITICAL] CS004: Unrestricted iam:PassRole
  Statement: 0
  Evidence: Action includes iam:PassRole, Resource='*'
  Fix: Scope iam:PassRole to named role ARNs and restrict iam:PassedToService.
```

## Development

Run the standard-library test suite:

```bash
python -m unittest discover -s tests -v
```

The CI workflow installs the package and runs the suite on Python 3.10, 3.11, and 3.12.

## Limitations

CloudSentinel performs deterministic static checks. It does not evaluate AWS Organizations service control policies, permission boundaries, resource state, variable substitution, or the complete effective permissions of an AWS principal. A clean report is not proof that a policy is safe; combine this tool with review and AWS-native policy validation.

## Security and privacy

Analysis runs locally and never contacts AWS. Do not commit real account identifiers, credentials, or confidential production policies. See [SECURITY.md](SECURITY.md) for responsible disclosure guidance.

## License

MIT
