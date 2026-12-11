import { useState } from "react";
import { formatScore, findingTone, groupFindings, severityCounts, tierHint, tierLabel } from "../lib/security";
import type { SecurityFinding, SecurityReport } from "../types/api";
import { Banner, StatusPill } from "./ui";

/** The security section of a scan: severity counts, tiered findings, notes. */
export function SecurityFindings({ security }: { security: SecurityReport }) {
  const counts = severityCounts(security.bySeverity);
  const groups = groupFindings(security.findings);
  return (
    <div className="security">
      <div className="security-head">
        {counts.length === 0 ? (
          <StatusPill tone="good">No security findings</StatusPill>
        ) : (
          counts.map((c) => (
            <StatusPill key={c.severity} tone={findingTone(c.severity)}>
              {c.count} {c.severity}
            </StatusPill>
          ))
        )}
        {security.pendingLookups > 0 && (
          <span className="small muted">Checking {security.pendingLookups} product(s) against known CVEs…</span>
        )}
      </div>
      {security.notes.map((n) => (
        <Banner key={n} tone="info">
          {n}
        </Banner>
      ))}
      {groups.map((g) => (
        <section key={g.tier} className="finding-group">
          <h3 className="chart-title">
            {tierLabel[g.tier]} <span className="muted small">· {tierHint[g.tier]}</span>
          </h3>
          {g.findings.map((f) => (
            <FindingCard key={f.id} f={f} />
          ))}
        </section>
      ))}
      {security.services.length > 0 && (
        <>
          <h3 className="chart-title">Identified services</h3>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th className="numeric">Port</th>
                  <th>Software</th>
                  <th>Confidence</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {security.services.map((s) => (
                  <tr key={`${s.port}-${s.protocol}-${s.source}-${s.evidence}`}>
                    <td className="numeric num">{s.port}</td>
                    <td>
                      {s.name ? (
                        `${s.name}${s.version ? ` ${s.version}` : ""}`
                      ) : (
                        <span className="muted">{s.protocol}, not identified</span>
                      )}
                    </td>
                    <td className="muted">{s.confidence}</td>
                    <td className="mono small break">{s.evidence}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}

export function FindingCard({ f }: { f: SecurityFinding }) {
  const [open, setOpen] = useState(f.tier === "known_exploited");
  const cves = f.cves ?? [];
  return (
    <article className={`finding tone-border-${findingTone(f.severity)}`}>
      <header>
        <StatusPill tone={findingTone(f.severity)}>{f.severity}</StatusPill>
        <strong>{f.title}</strong>
      </header>
      <p className="mono small break">{f.evidence}</p>
      <p>{f.explanation}</p>
      <p>
        <strong>Fix:</strong> {f.remediation}
      </p>
      {cves.length > 0 && (
        <>
          <button type="button" className="btn small-btn" onClick={() => setOpen(!open)} aria-expanded={open}>
            {open ? "Hide" : "Show"} {cves.length + (f.moreCves ?? 0)} CVE{cves.length + (f.moreCves ?? 0) === 1 ? "" : "s"}
          </button>
          {open && (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Severity</th>
                    <th className="numeric">CVSS</th>
                    <th>Exploited</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {cves.map((c) => (
                    <tr key={c.id}>
                      <td className="mono nowrap">
                        <a href={c.url} target="_blank" rel="noreferrer">
                          {c.id}
                        </a>
                      </td>
                      <td>
                        <StatusPill tone={findingTone(c.severity)}>{c.severity || "unscored"}</StatusPill>
                      </td>
                      <td className="numeric num">{formatScore(c.score)}</td>
                      <td>{c.kev ? <span className="tone-text-critical">Yes{c.ransomware ? ", ransomware" : ""}</span> : "—"}</td>
                      <td className="small">{c.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {(f.moreCves ?? 0) > 0 && <p className="small muted">and {f.moreCves} more, lower in priority.</p>}
            </div>
          )}
        </>
      )}
    </article>
  );
}
