# Security policy

TrailOps is a portfolio / lab project. It is **not** intended for production use, and Phase 1 never connects to a real AWS account.

## Reporting a vulnerability

Please report security issues privately through GitHub's **"Report a vulnerability"** (private vulnerability reporting) on this
repository rather than in a public issue. Include steps to reproduce and the commit you tested. Expect a reply within a few days.

## Using it safely

- Never put real AWS credentials, real passwords or production CloudTrail data into this repository or its `.env`.
- Run it only on `127.0.0.1` (the default). It has no TLS and is not hardened for exposure to a network.
- Remediation is deliberately narrow: it can only **deactivate** access keys of IAM users that are both allow-listed in
  `trailops.yaml` and tagged `trailops-lab=true`. Keep it that way when connecting to AWS in Phase 2 (see `docs/aws-setup.md`).

## Security design

See [docs/threat-model.md](docs/threat-model.md) for the STRIDE review (what is mitigated, where, and what risk remains) and
[docs/architecture.md](docs/architecture.md) for the design. Security checks in CI: ruff (incl. bandit rules), pytest, pip-audit,
npm audit and gitleaks.
