import type { Tone } from "./status";
import type { FindingSeverity, FindingTier, IntelSource, SecurityFinding } from "../types/api";

export const SEVERITIES: FindingSeverity[] = ["critical", "high", "medium", "low", "info"];

export function findingTone(s: string): Tone {
  switch (s) {
    case "critical":
      return "critical";
    case "high":
      return "serious";
    case "medium":
      return "warning";
    case "low":
      return "info";
    default:
      return "muted";
  }
}

export const tierLabel: Record<FindingTier, string> = {
  known_exploited: "Known exploited",
  version_match: "Version match",
  configuration: "Configuration",
  exposure: "Exposure",
};

/** One-line explanation of what a tier does and doesn't claim. */
export const tierHint: Record<FindingTier, string> = {
  known_exploited: "The announced version matches CVEs that CISA lists as exploited in the wild.",
  version_match: "The announced version falls in a CVE's affected range. Distributions often backport fixes, so confirm the patch level.",
  configuration: "Measured directly by the scan.",
  exposure: "A risky service is reachable. Not a vulnerability by itself.",
};

export const sourceLabel: Record<IntelSource["source"], string> = {
  kev: "CISA Known Exploited Vulnerabilities",
  nvd: "NIST NVD recent CVEs",
  advisories: "CISA advisories",
};

/** Status of one feed for display. */
export function sourceState(s: IntelSource): { tone: Tone; text: string } {
  if (s.error && (!s.lastSuccess || (s.lastAttempt && s.lastAttempt > s.lastSuccess))) {
    return { tone: s.lastSuccess ? "warning" : "critical", text: s.lastSuccess ? "Last refresh failed" : "Failed" };
  }
  if (!s.lastSuccess) return { tone: "muted", text: "Not synced yet" };
  return { tone: "good", text: `${s.items.toLocaleString()} items` };
}

/** Counts by severity, in severity order, skipping zeros. */
export function severityCounts(by: Partial<Record<FindingSeverity, number>>): { severity: FindingSeverity; count: number }[] {
  return SEVERITIES.map((severity) => ({ severity, count: by[severity] ?? 0 })).filter((c) => c.count > 0);
}

/** The CVSS score as text. */
export function formatScore(v: number | null | undefined): string {
  return v == null ? "—" : v.toFixed(1);
}

/** Toggle membership in a selection capped at max, dropping the oldest. */
export function toggleCapped<T>(list: T[], item: T, max: number): T[] {
  if (list.includes(item)) return list.filter((x) => x !== item);
  const next = [...list, item];
  return next.length > max ? next.slice(next.length - max) : next;
}

/** Findings grouped for display: actionable tiers first. */
export function groupFindings(findings: SecurityFinding[]): { tier: FindingTier; findings: SecurityFinding[] }[] {
  const order: FindingTier[] = ["known_exploited", "version_match", "configuration", "exposure"];
  return order.map((tier) => ({ tier, findings: findings.filter((f) => f.tier === tier) })).filter((g) => g.findings.length > 0);
}

/** Relative bar widths, 0-100, for a list of counts. */
export function barWidths(counts: number[]): number[] {
  const top = Math.max(1, ...counts);
  return counts.map((c) => Math.round((c / top) * 100));
}
