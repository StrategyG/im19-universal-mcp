# Security Policy — IM19 Universal MCP

IM19 Universal MCP is part of the [StrategyG](https://github.com/StrategyG)
ecosystem. It has been dormant since November 2026; the 0.3.0 baseline is a
read-only gateway and it is **not production-ready** (see the status note in
`README.md` and `docs/PRODUCTION_READINESS.md`). There is no LICENSE file
yet; this document grants no rights to use, copy, modify, or distribute the
code.

## Reporting a vulnerability

- Report privately to the repository owner (StrategyG). Use GitHub's
  "Report a vulnerability" flow if it is available on this repository;
  otherwise contact the owner through a private channel you already have.
- Do not open a public issue containing exploit details, OAuth material,
  provider credentials, or data from a real account or deployment.
- Include the affected component/version, reproduction steps without real
  accounts or real credentials, the impact you observed, and any suggested
  mitigation.
- Do not test against accounts, deployments, or provider data you do not
  own, and do not run disruptive tests (DoS, brute force, spam) without
  prior written permission.
- Because the repository is dormant, there is no response-time SLA.

## Operator practices

- Keep gateway, database, and provider credentials in environment variables
  or a secret store only. Never commit `.env` files, keys, or tokens;
  `.env.example` contains placeholder names only.
- The ChatGPT-to-MCP OAuth issuer and the Google OAuth provider are separate
  authorization relationships; never weaken the same-subject checks that
  bind a browser callback to the authenticated MCP subject.
- Provider credentials belong in the encrypted vault, never in logs, issues,
  or chat transcripts.
- The write path is an opt-in, approval-gated prototype. Do not enable it in
  a deployment that expects production write guarantees.
- If a credential may have leaked, rotate/revoke it first, then report.
