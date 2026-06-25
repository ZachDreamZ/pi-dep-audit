/**
 * pi-dep-audit — Dependency Audit Extension
 *
 * Provides tools and commands for auditing npm dependencies:
 *   1. dep-audit  — Full audit: CVEs + outdated + licenses
 *   2. dep-fix    — Auto-fix vulnerabilities by bumping to safe versions
 *   3. /audit     — Slash command to run audit from the TUI
 */

import { execSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

// ── Types ───────────────────────────────────────────────────────────

interface OsvVulnerability {
  id: string;
  summary: string;
  severity?: string;
  aliases?: string[];
  affected?: Array<{
    package: { name: string; ecosystem: string };
    ranges?: Array<{ type: string; events: Array<{ introduced?: string; fixed?: string }> }>;
    versions?: string[];
  }>;
  database_specific?: { severity?: string };
}

interface OsvResponse {
  vulns?: OsvVulnerability[];
}

interface OutdatedInfo {
  current: string;
  wanted: string;
  latest: string;
  location?: string;
  type?: string;
}

interface AuditReport {
  project: string;
  timestamp: string;
  vulnerabilities: {
    total: number;
    critical: number;
    high: number;
    moderate: number;
    low: number;
    details: Array<{
      package: string;
      severity: string;
      title: string;
      id: string;
      fixedIn?: string;
    }>;
  };
  outdated: {
    total: number;
    major: number;
    minor: number;
    patch: number;
    details: Array<{
      package: string;
      current: string;
      wanted: string;
      latest: string;
      severity: string;
    }>;
  };
  licenses: {
    total: number;
    issues: Array<{
      package: string;
      license: string;
      issue: string;
    }>;
    summary: Record<string, number>;
  };
  fixable: Array<{
    package: string;
    action: string;
    from: string;
    to: string;
  }>;
}

// ── Helpers ─────────────────────────────────────────────────────────

function getProjectRoot(): string {
  return process.cwd();
}

function getPackageJsonPath(): string {
  return resolve(getProjectRoot(), "package.json");
}

function readPackageJson(): Record<string, unknown> {
  const pkgPath = getPackageJsonPath();
  if (!existsSync(pkgPath)) {
    throw new Error("No package.json found in current directory");
  }
  return JSON.parse(readFileSync(pkgPath, "utf-8")) as Record<string, unknown>;
}

function getAllDeps(pkg: Record<string, unknown>): Record<string, string> {
  const deps = (pkg.dependencies as Record<string, string>) ?? {};
  const devDeps = (pkg.devDependencies as Record<string, string>) ?? {};
  return { ...deps, ...devDeps };
}

function exec(cmd: string, cwd?: string): string {
  try {
    return execSync(cmd, {
      cwd: cwd ?? getProjectRoot(),
      encoding: "utf-8",
      timeout: 30_000,
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    if (e.stdout) return e.stdout;
    if (e.stderr) throw new Error(e.stderr);
    throw new Error(e.message ?? "Command failed");
  }
}

async function queryOsv(packageName: string, version: string): Promise<OsvVulnerability[]> {
  const body = {
    version: version,
    package: { name: packageName, ecosystem: "npm" },
  };

  try {
    const resp = await fetch("https://api.osv.dev/v1/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });

    if (!resp.ok) return [];
    const data = (await resp.json()) as OsvResponse;
    return data.vulns ?? [];
  } catch {
    return [];
  }
}

function getSeverity(vuln: OsvVulnerability): string {
  // Check database_specific severity
  if (vuln.database_specific?.severity) {
    return vuln.database_specific.severity.toLowerCase();
  }
  // Check CVSS-based severity
  if (vuln.severity) {
    const score = parseFloat(vuln.severity);
    if (!Number.isNaN(score)) {
      if (score >= 9.0) return "critical";
      if (score >= 7.0) return "high";
      if (score >= 4.0) return "moderate";
      return "low";
    }
    return vuln.severity.toLowerCase();
  }
  return "moderate";
}

function classifySemverBump(current: string, target: string): "major" | "minor" | "patch" {
  const parse = (v: string) => {
    const cleaned = v.replace(/^[^0-9]*/, "");
    const parts = cleaned.split(".").map(Number);
    return { major: parts[0] ?? 0, minor: parts[1] ?? 0, patch: parts[2] ?? 0 };
  };
  const c = parse(current);
  const t = parse(target);
  if (t.major > c.major) return "major";
  if (t.minor > c.minor) return "minor";
  return "patch";
}

function getProjectLicense(): string {
  try {
    const pkg = readPackageJson();
    const lic = pkg.license;
    if (typeof lic === "string") return lic;
    if (typeof lic === "object" && lic !== null && "type" in lic) {
      return (lic as { type: string }).type;
    }
    return "UNKNOWN";
  } catch {
    return "UNKNOWN";
  }
}

function getInstalledLicenses(): Record<string, string> {
  const root = getProjectRoot();
  const nodeModulesDir = join(root, "node_modules");
  const result: Record<string, string> = {};

  if (!existsSync(nodeModulesDir)) return result;

  try {
    // Use npm ls to get the dependency tree
    const output = exec("npm ls --all --json 2>/dev/null || true");
    const tree = JSON.parse(output) as Record<string, unknown>;

    function walk(deps: Record<string, unknown>, prefix = ""): void {
      for (const [name, info] of Object.entries(deps)) {
        if (typeof info !== "object" || info === null) continue;
        const dep = info as { version?: string; dependencies?: Record<string, unknown> };

        if (dep.version) {
          const pkgJsonPath = join(nodeModulesDir, name, "package.json");
          if (existsSync(pkgJsonPath)) {
            try {
              const pkgJson = JSON.parse(readFileSync(pkgJsonPath, "utf-8")) as Record<
                string,
                unknown
              >;
              const lic = pkgJson.license;
              if (typeof lic === "string") {
                result[name] = lic;
              } else if (typeof lic === "object" && lic !== null && "type" in lic) {
                result[name] = (lic as { type: string }).type;
              } else {
                result[name] = "UNKNOWN";
              }
            } catch {
              result[name] = "UNKNOWN";
            }
          }
        }

        if (dep.dependencies) {
          walk(dep.dependencies, `${prefix}${name}/`);
        }
      }
    }

    const deps = tree.dependencies as Record<string, unknown> | undefined;
    if (deps) walk(deps);
  } catch {
    // Fallback: scan node_modules directly
    try {
      const dirs = exec(`ls "${nodeModulesDir}"`).trim().split("\n").filter(Boolean);
      for (const dir of dirs) {
        if (dir.startsWith(".")) continue;
        const pkgJsonPath = join(nodeModulesDir, dir, "package.json");
        if (existsSync(pkgJsonPath)) {
          try {
            const pkgJson = JSON.parse(readFileSync(pkgJsonPath, "utf-8")) as Record<
              string,
              unknown
            >;
            const lic = pkgJson.license;
            if (typeof lic === "string") {
              result[dir] = lic;
            } else if (typeof lic === "object" && lic !== null && "type" in lic) {
              result[dir] = (lic as { type: string }).type;
            } else {
              result[dir] = "UNKNOWN";
            }
          } catch {
            // skip
          }
        }
      }
    } catch {
      // skip
    }
  }

  return result;
}

function checkLicenseIssues(
  licenses: Record<string, string>,
  projectLicense: string,
): Array<{ package: string; license: string; issue: string }> {
  const issues: Array<{ package: string; license: string; issue: string }> = [];
  const isPermissive = (lic: string) =>
    [
      "MIT",
      "ISC",
      "BSD-2-Clause",
      "BSD-3-Clause",
      "Apache-2.0",
      "0BSD",
      "Unlicense",
      "CC0-1.0",
    ].includes(lic);
  const isCopyleft = (lic: string) =>
    ["GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-2.1", "LGPL-3.0", "EUPL-1.1", "EUPL-1.2"].includes(
      lic,
    ) ||
    lic.includes("GPL") ||
    lic.includes("AGPL");

  for (const [pkg, lic] of Object.entries(licenses)) {
    if (lic === "UNKNOWN") {
      issues.push({ package: pkg, license: lic, issue: "License could not be determined" });
      continue;
    }
    if (isPermissive(projectLicense) && isCopyleft(lic)) {
      issues.push({
        package: pkg,
        license: lic,
        issue: `Copyleft license (${lic}) in permissive project (${projectLicense})`,
      });
    }
  }

  return issues;
}

function getOutdated(): Record<string, OutdatedInfo> {
  try {
    const output = exec("npm outdated --json 2>/dev/null || true");
    if (!output.trim()) return {};
    return JSON.parse(output) as Record<string, OutdatedInfo>;
  } catch {
    return {};
  }
}

function formatReport(report: AuditReport): string {
  const lines: string[] = [];
  const bar = "═".repeat(60);

  lines.push(`╔${bar}╗`);
  lines.push(`║  📦 DEPENDENCY AUDIT REPORT`);
  lines.push(`║  Project: ${report.project}`);
  lines.push(`║  ${report.timestamp}`);
  lines.push(`╚${bar}╝`);
  lines.push("");

  // Vulnerabilities section
  lines.push("🔒 VULNERABILITIES");
  lines.push("─".repeat(40));
  if (report.vulnerabilities.total === 0) {
    lines.push("  ✅ No known vulnerabilities found");
  } else {
    lines.push(`  Total: ${report.vulnerabilities.total}`);
    if (report.vulnerabilities.critical > 0)
      lines.push(`  🔴 Critical: ${report.vulnerabilities.critical}`);
    if (report.vulnerabilities.high > 0) lines.push(`  🟠 High: ${report.vulnerabilities.high}`);
    if (report.vulnerabilities.moderate > 0)
      lines.push(`  🟡 Moderate: ${report.vulnerabilities.moderate}`);
    if (report.vulnerabilities.low > 0) lines.push(`  🟢 Low: ${report.vulnerabilities.low}`);
    lines.push("");
    for (const v of report.vulnerabilities.details) {
      const sevIcon =
        v.severity === "critical"
          ? "🔴"
          : v.severity === "high"
            ? "🟠"
            : v.severity === "moderate"
              ? "🟡"
              : "🟢";
      lines.push(`  ${sevIcon} ${v.package} — ${v.title}`);
      lines.push(`     ID: ${v.id}${v.fixedIn ? ` | Fix: ${v.fixedIn}` : ""}`);
    }
  }
  lines.push("");

  // Outdated section
  lines.push("📊 OUTDATED PACKAGES");
  lines.push("─".repeat(40));
  if (report.outdated.total === 0) {
    lines.push("  ✅ All dependencies are up to date");
  } else {
    lines.push(
      `  Total: ${report.outdated.total} (${report.outdated.major} major, ${report.outdated.minor} minor, ${report.outdated.patch} patch)`,
    );
    lines.push("");
    for (const o of report.outdated.details) {
      const icon = o.severity === "major" ? "🔴" : o.severity === "minor" ? "🟡" : "🟢";
      lines.push(`  ${icon} ${o.package}: ${o.current} → ${o.latest} (${o.severity})`);
    }
  }
  lines.push("");

  // Licenses section
  lines.push("📜 LICENSES");
  lines.push("─".repeat(40));
  lines.push(`  Total packages: ${report.licenses.total}`);
  const summaryEntries = Object.entries(report.licenses.summary).sort((a, b) => b[1] - a[1]);
  for (const [lic, count] of summaryEntries.slice(0, 8)) {
    lines.push(`  ${lic}: ${count}`);
  }
  if (summaryEntries.length > 8) {
    lines.push(`  ... and ${summaryEntries.length - 8} more`);
  }
  if (report.licenses.issues.length > 0) {
    lines.push("");
    lines.push("  ⚠️  License Issues:");
    for (const issue of report.licenses.issues) {
      lines.push(`    • ${issue.package}: ${issue.issue}`);
    }
  }
  lines.push("");

  // Fixable section
  if (report.fixable.length > 0) {
    lines.push("🔧 FIXABLE");
    lines.push("─".repeat(40));
    for (const f of report.fixable) {
      lines.push(`  • ${f.package}: ${f.from} → ${f.to} (${f.action})`);
    }
    lines.push("");
    lines.push("  Run /fix or dep-fix tool to apply fixes automatically.");
  }

  return lines.join("\n");
}

// ── Core Audit Logic ────────────────────────────────────────────────

async function runAudit(): Promise<AuditReport> {
  const pkg = readPackageJson();
  const allDeps = getAllDeps(pkg);
  const projectName = (pkg.name as string) ?? "unknown";
  const projectLicense = getProjectLicense();

  // 1. Check vulnerabilities via OSV.dev
  const vulnDetails: AuditReport["vulnerabilities"]["details"] = [];
  const severityCounts = { critical: 0, high: 0, moderate: 0, low: 0 };

  const depEntries = Object.entries(allDeps);
  const vulnChecks = depEntries.map(async ([name, versionSpec]) => {
    // Extract clean version (remove ^, ~, >=, etc.)
    const cleanVersion = versionSpec.replace(/^[^0-9]*/, "").split(" ")[0];
    if (!cleanVersion) return [];

    const vulns = await queryOsv(name, cleanVersion);
    return vulns.map((v) => ({
      package: name,
      severity: getSeverity(v),
      title: v.summary ?? "No description",
      id: v.id,
      fixedIn: v.affected?.[0]?.ranges?.[0]?.events?.find((e) => e.fixed)?.fixed,
    }));
  });

  const vulnResults = await Promise.all(vulnChecks);
  for (const results of vulnResults) {
    for (const v of results) {
      vulnDetails.push(v);
      const sev = v.severity as keyof typeof severityCounts;
      if (sev in severityCounts) severityCounts[sev]++;
    }
  }

  // 2. Check outdated packages
  const outdatedRaw = getOutdated();
  const outdatedDetails: AuditReport["outdated"]["details"] = [];
  let majorCount = 0;
  let minorCount = 0;
  let patchCount = 0;

  for (const [name, info] of Object.entries(outdatedRaw)) {
    const bump = classifySemverBump(info.current, info.latest);
    if (bump === "major") majorCount++;
    else if (bump === "minor") minorCount++;
    else patchCount++;

    outdatedDetails.push({
      package: name,
      current: info.current,
      wanted: info.wanted,
      latest: info.latest,
      severity: bump,
    });
  }

  // 3. Check licenses
  const licenses = getInstalledLicenses();
  const licenseSummary: Record<string, number> = {};
  for (const lic of Object.values(licenses)) {
    licenseSummary[lic] = (licenseSummary[lic] ?? 0) + 1;
  }
  const licenseIssues = checkLicenseIssues(licenses, projectLicense);

  // 4. Determine fixable items
  const fixable: AuditReport["fixable"] = [];

  // Vulnerabilities with known fixes
  for (const v of vulnDetails) {
    if (v.fixedIn) {
      fixable.push({
        package: v.package,
        action: "security-update",
        from: allDeps[v.package] ?? "unknown",
        to: v.fixedIn,
      });
    }
  }

  // Outdated packages that can be bumped to "wanted"
  for (const o of outdatedDetails) {
    if (o.current !== o.wanted) {
      fixable.push({
        package: o.package,
        action: "version-update",
        from: o.current,
        to: o.wanted,
      });
    }
  }

  // Deduplicate fixable
  const fixableMap = new Map<string, (typeof fixable)[0]>();
  for (const f of fixable) {
    const existing = fixableMap.get(f.package);
    if (!existing || f.action === "security-update") {
      fixableMap.set(f.package, f);
    }
  }

  return {
    project: projectName,
    timestamp: new Date().toISOString(),
    vulnerabilities: {
      total: vulnDetails.length,
      ...severityCounts,
      details: vulnDetails.sort((a, b) => {
        const order = { critical: 0, high: 1, moderate: 2, low: 3 };
        return (
          (order[a.severity as keyof typeof order] ?? 4) -
          (order[b.severity as keyof typeof order] ?? 4)
        );
      }),
    },
    outdated: {
      total: outdatedDetails.length,
      major: majorCount,
      minor: minorCount,
      patch: patchCount,
      details: outdatedDetails.sort((a, b) => {
        const order = { major: 0, minor: 1, patch: 2 };
        return (
          (order[a.severity as keyof typeof order] ?? 3) -
          (order[b.severity as keyof typeof order] ?? 3)
        );
      }),
    },
    licenses: {
      total: Object.keys(licenses).length,
      issues: licenseIssues,
      summary: licenseSummary,
    },
    fixable: [...fixableMap.values()],
  };
}

async function runFix(): Promise<{ fixed: string[]; failed: string[]; report: string }> {
  const report = await runAudit();
  const fixed: string[] = [];
  const failed: string[] = [];

  if (report.fixable.length === 0) {
    return { fixed, failed, report: "✅ Nothing to fix — all dependencies are clean." };
  }

  // Group by action type
  const securityUpdates = report.fixable.filter((f) => f.action === "security-update");
  const versionUpdates = report.fixable.filter((f) => f.action === "version-update");

  // Apply security updates first (most important)
  for (const fix of securityUpdates) {
    try {
      exec(`npm install ${fix.package}@${fix.to} --save`);
      fixed.push(`${fix.package}: ${fix.from} → ${fix.to} (security)`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "unknown error";
      failed.push(`${fix.package}: ${msg}`);
    }
  }

  // Apply version updates (non-breaking: wanted version)
  for (const fix of versionUpdates) {
    // Skip if already fixed by security update
    if (fixed.some((f) => f.startsWith(fix.package))) continue;
    try {
      exec(`npm install ${fix.package}@${fix.to} --save`);
      fixed.push(`${fix.package}: ${fix.from} → ${fix.to}`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "unknown error";
      failed.push(`${fix.package}: ${msg}`);
    }
  }

  const lines: string[] = [];
  lines.push("🔧 DEPENDENCY FIX RESULTS");
  lines.push("─".repeat(40));
  if (fixed.length > 0) {
    lines.push(`✅ Fixed ${fixed.length} package(s):`);
    for (const f of fixed) lines.push(`  • ${f}`);
  }
  if (failed.length > 0) {
    lines.push(`❌ Failed to fix ${failed.length} package(s):`);
    for (const f of failed) lines.push(`  • ${f}`);
  }

  return { fixed, failed, report: lines.join("\n") };
}

// ── Extension Registration ──────────────────────────────────────────

export default function (pi: ExtensionAPI) {
  // ── Tool: dep-audit ─────────────────────────────────────────────
  pi.registerTool({
    name: "dep-audit",
    label: "Dependency Audit",
    description:
      "Run a full dependency audit: check for known vulnerabilities (CVEs) via OSV.dev, flag outdated packages with semver-aware severity, and detect license compliance issues. Returns a structured report with actionable fix suggestions.",
    parameters: Type.Object({}),
    async execute(_toolCallId, _params, _signal, _onUpdate, _ctx) {
      try {
        const report = await runAudit();
        const formatted = formatReport(report);
        return {
          content: [{ type: "text", text: formatted }],
          details: report,
        };
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Unknown error";
        return {
          content: [{ type: "text", text: `❌ Audit failed: ${msg}` }],
          details: { error: msg },
        };
      }
    },
  });

  // ── Tool: dep-fix ───────────────────────────────────────────────
  pi.registerTool({
    name: "dep-fix",
    label: "Dependency Fix",
    description:
      "Auto-fix dependency vulnerabilities by bumping packages to safe versions. Runs a security-focused update: applies CVE fixes first, then non-breaking version updates. Returns a summary of what was fixed and what failed.",
    parameters: Type.Object({
      dry_run: Type.Optional(
        Type.Boolean({
          description: "If true, show what would be fixed without making changes",
          default: false,
        }),
      ),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, _ctx) {
      try {
        if (params.dry_run) {
          const report = await runAudit();
          if (report.fixable.length === 0) {
            return {
              content: [{ type: "text", text: "✅ Nothing to fix — all dependencies are clean." }],
              details: { fixable: [] },
            };
          }
          const lines: string[] = [];
          lines.push("🔧 DRY RUN — Would fix:");
          for (const f of report.fixable) {
            lines.push(`  • ${f.package}: ${f.from} → ${f.to} (${f.action})`);
          }
          return {
            content: [{ type: "text", text: lines.join("\n") }],
            details: { fixable: report.fixable, dry_run: true },
          };
        }

        const result = await runFix();
        return {
          content: [{ type: "text", text: result.report }],
          details: { fixed: result.fixed, failed: result.failed },
        };
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Unknown error";
        return {
          content: [{ type: "text", text: `❌ Fix failed: ${msg}` }],
          details: { error: msg },
        };
      }
    },
  });

  // ── Command: /audit ─────────────────────────────────────────────
  pi.registerCommand("audit", {
    description: "Run dependency audit and display report",
    handler: async (_args, ctx) => {
      ctx.ui.notify("🔍 Running dependency audit...", "info");
      try {
        const report = await runAudit();
        const formatted = formatReport(report);
        ctx.ui.notify(formatted, "info");
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "Unknown error";
        ctx.ui.notify(`❌ Audit failed: ${msg}`, "error");
      }
    },
  });

  // ── Event: session_start ────────────────────────────────────────
  pi.on("session_start", async (_event, ctx) => {
    ctx.ui.notify("📦 pi-dep-audit loaded — run /audit to check dependencies", "info");
  });
}
