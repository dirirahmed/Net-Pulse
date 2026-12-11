import { describe, expect, it } from "vitest";
import { barWidths, findingTone, formatScore, groupFindings, severityCounts, sourceState, toggleCapped } from "./security";
import type { SecurityFinding } from "../types/api";

const f = (id: string, tier: SecurityFinding["tier"]): SecurityFinding => ({
  id,
  tier,
  severity: "high",
  title: id,
  evidence: "",
  explanation: "",
  remediation: "",
});

describe("security helpers", () => {
  it("maps severities to tones", () => {
    expect(findingTone("critical")).toBe("critical");
    expect(findingTone("high")).toBe("serious");
    expect(findingTone("medium")).toBe("warning");
    expect(findingTone("info")).toBe("muted");
  });

  it("orders severity counts and skips zeros", () => {
    expect(severityCounts({ low: 2, critical: 1 })).toEqual([
      { severity: "critical", count: 1 },
      { severity: "low", count: 2 },
    ]);
  });

  it("groups findings with actionable tiers first", () => {
    const g = groupFindings([f("a", "exposure"), f("b", "known_exploited"), f("c", "exposure")]);
    expect(g.map((x) => x.tier)).toEqual(["known_exploited", "exposure"]);
    expect(g[1].findings.map((x) => x.id)).toEqual(["a", "c"]);
  });

  it("caps a selection, dropping the oldest", () => {
    expect(toggleCapped([1, 2], 3, 2)).toEqual([2, 3]);
    expect(toggleCapped([1, 2], 1, 2)).toEqual([2]);
    expect(toggleCapped([], 5, 2)).toEqual([5]);
  });

  it("describes feed status", () => {
    expect(sourceState({ source: "kev", lastAttempt: null, lastSuccess: null, items: 0 }).text).toBe("Not synced yet");
    expect(sourceState({ source: "kev", lastAttempt: "2026-12-02", lastSuccess: "2026-12-01", error: "HTTP 500", items: 5 }).tone).toBe(
      "warning",
    );
    expect(sourceState({ source: "kev", lastAttempt: "2026-12-02", lastSuccess: null, error: "HTTP 500", items: 0 }).tone).toBe("critical");
    expect(sourceState({ source: "kev", lastAttempt: "2026-12-01", lastSuccess: "2026-12-01", items: 1300 }).tone).toBe("good");
  });

  it("formats scores and bars", () => {
    expect(formatScore(null)).toBe("—");
    expect(formatScore(9.8)).toBe("9.8");
    expect(barWidths([5, 10, 0])).toEqual([50, 100, 0]);
    expect(barWidths([])).toEqual([]);
  });
});
