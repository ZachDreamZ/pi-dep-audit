---
name: dep-audit
description: Audit npm dependencies for vulnerabilities, outdated packages, and license compliance
version: 1.0.0
author: ZachDreamZ
license: MIT
tags: [security, dependencies, audit, licenses, vulnerabilities]
---

# Dependency Audit

Audit npm project dependencies directly from your pi.dev agent context.

## When to Use

- Before committing dependency changes
- During code review to check for known CVEs
- When onboarding to a new project
- Periodic supply chain security checks

## Tools

### dep-audit

Run a full dependency audit. Checks:

1. **Vulnerabilities** — queries [OSV.dev](https://osv.dev) for known CVEs against your exact versions
2. **Outdated packages** — runs `npm outdated` with semver-aware severity classification
3. **License compliance** — detects copyleft (GPL/AGPL) in permissive (MIT/BSD) projects

Returns a structured JSON report plus a human-readable summary.

### dep-fix

Auto-fix vulnerabilities by bumping to safe versions. Strategy:

1. Apply security updates first (CVE fixes)
2. Then apply non-breaking version updates (wanted version)
3. Reports what was fixed and what failed

Use `dry_run: true` to preview without making changes.

## Commands

### /audit

Slash command that runs the full audit and displays the report in the TUI.

## Tips

- Run `npm install` first so `node_modules` exists for license scanning
- The audit uses OSV.dev which is free and requires no API key
- For CI integration, use the `dep-audit` tool's structured JSON output
- Use `dep-fix --dry-run` before applying changes in production
