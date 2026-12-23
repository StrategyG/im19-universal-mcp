# Contributing — IM19 Universal MCP

IM19 Universal MCP is part of the [StrategyG](https://github.com/StrategyG)
ecosystem. It has been dormant since November 2026; the 0.3.0 baseline is a
read-only gateway and it is **not production-ready**.

## Licence status first

There is **no LICENSE file yet**, so this repository grants no rights to
use, copy, modify, or distribute the code, and it is not yet an open-source
project. Please open an issue to discuss before sending a pull request;
contributions can only be accepted under terms agreed with the owner until
a licence is chosen.

## Rules for agreed contributions

1. Work on a branch and open a pull request; do not push directly to
   `main`, and do not merge or deploy without the owner's explicit approval.
2. Never commit secrets: `.env` files, API keys, OAuth material, provider
   credentials, or real account data. Use `.env.example` as a placeholder
   reference only.
3. Keep the existing CI green (`IM19 CI` in `.github/workflows/ci.yml`,
   plus the security and PostgreSQL integration workflows where they apply)
   and say honestly in the PR what was and was not tested. A green CI run
   on dormant code is not a production claim, and no live Google, YouTube,
   or ChatGPT connection may be claimed without evidence.
4. Do not change the licence status, the dormant/not-production-ready
   status wording, the read-only baseline, or the approval gating on the
   write prototype without the owner's written decision.
5. Report vulnerabilities privately as described in `SECURITY.md`, not in a
   public issue.
