# Changelog

## [1.0.0] - 2026-06-25

### Added
- `dep-audit` tool: full dependency audit (CVEs + outdated + licenses)
- `dep-fix` tool: auto-fix vulnerabilities by bumping to safe versions
- `/audit` slash command: run audit from the TUI
- OSV.dev integration for CVE lookups (no API key needed)
- Semver-aware outdated package severity classification
- License compliance checking (copyleft detection in permissive projects)
- Structured JSON report output + human-readable summary
