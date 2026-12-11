import { useCallback, useEffect, useState } from "react";
import { FindingCard, SecurityFindings } from "../components/SecurityFindings";
import { IconRefresh } from "../components/icons";
import { Banner, EmptyState, KeyValue, Panel, StatusPill } from "../components/ui";
import { usePolling } from "../hooks/usePolling";
import { formatRelative } from "../lib/format";
import { barWidths, findingTone, formatScore, sourceLabel, sourceState, toggleCapped } from "../lib/security";
import { api } from "../services/api";
import type { CompareResponse, CVEListResponse, KEVListResponse, ScanResponse, ScanSummary } from "../types/api";

const STATUS_POLL_MS = 15_000;
const PENDING_POLL_MS = 5_000;
const PAGE = 50;

export function Security({ readOnly = false }: { readOnly?: boolean }) {
  return (
    <div className="page security-page">
      <IntelPanel readOnly={readOnly} />
      <ScanHistory />
      <IntelBrowser />
    </div>
  );
}

function IntelPanel({ readOnly }: { readOnly: boolean }) {
  const fetcher = useCallback(() => api.intelSummary(), []);
  const { data, error, refresh } = usePolling(fetcher, STATUS_POLL_MS);
  const [msg, setMsg] = useState<string | null>(null);
  const status = data?.status;
  const sum = data?.summary;

  const sync = async () => {
    setMsg(null);
    try {
      await api.intelSync();
      setMsg("Refreshing the feeds. Without an NVD API key the CVE download takes a minute or two.");
      refresh();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <Panel
      title="Vulnerability intelligence"
      aside={
        status?.enabled &&
        !readOnly && (
          <button type="button" className="btn small-btn btn-icon" onClick={sync}>
            <IconRefresh /> Sync now
          </button>
        )
      }
    >
      {error && <Banner tone="warning">{error}</Banner>}
      {status && !status.enabled && (
        <Banner tone="info">
          Intelligence feeds are off. When on, Net-Pulse downloads CISA's Known Exploited Vulnerabilities catalog, recent CVEs from the NIST
          NVD and CISA advisories in the background, and checks the software versions your scans find against them.{" "}
          {!readOnly && <a href="#/settings">Turn it on in Settings.</a>}
        </Banner>
      )}
      {msg && <p className="small muted">{msg}</p>}
      {status && (
        <div className="intel-sources">
          {status.sources.map((s) => {
            const st = sourceState(s);
            return (
              <div key={s.source} className="intel-source">
                <div className="small">{sourceLabel[s.source]}</div>
                <StatusPill tone={st.tone}>{st.text}</StatusPill>
                <div className="small muted">
                  {s.lastSuccess ? `updated ${formatRelative(s.lastSuccess)}` : ""}
                  {s.error ? ` · ${s.error}` : ""}
                </div>
              </div>
            );
          })}
        </div>
      )}
      {status?.enabled && !status.nvdKey && (
        <p className="small muted">
          No NVD API key: CVE downloads are spaced 6 s apart to respect the NVD's public rate limit. Set NVD_API_KEY to go faster.
        </p>
      )}
      {sum && sum.total + sum.kevTotal > 0 && (
        <>
          <div className="intel-tiles">
            <Tile label={`New CVEs, last ${sum.days} days`} value={sum.total} />
            <Tile label="Of those, critical" value={sum.bySeverity?.find((c) => c.key === "critical")?.count ?? 0} tone="critical" />
            <Tile label={`Added to KEV, last ${sum.days} days`} value={sum.kevAdded} tone="serious" />
            <Tile label="KEV entries used in ransomware" value={sum.kevRansomware} />
            <Tile label="KEV catalog total" value={sum.kevTotal} />
          </div>
          <div className="grid-2">
            <Bars title="New CVEs by week" items={(sum.byWeek ?? []).map((c) => ({ key: `week of ${c.key}`, count: c.count }))} />
            <Bars title="Most common weaknesses (CWE)" items={sum.topCwes ?? []} />
            <Bars title="New CVEs by severity" items={sum.bySeverity ?? []} />
            <Bars title={`Vendors added to KEV, last ${sum.days} days`} items={sum.kevVendors ?? []} />
          </div>
        </>
      )}
    </Panel>
  );
}

function Tile({ label, value, tone }: { label: string; value: number; tone?: "critical" | "serious" }) {
  return (
    <div className="intel-tile">
      <div className={`intel-tile-value num ${tone ? `tone-text-${tone}` : ""}`}>{value.toLocaleString()}</div>
      <div className="small muted">{label}</div>
    </div>
  );
}

function Bars({ title, items }: { title: string; items: { key: string; count: number }[] }) {
  const widths = barWidths(items.map((i) => i.count));
  return (
    <div>
      <h3 className="chart-title">{title}</h3>
      {items.length === 0 ? (
        <p className="small muted">No data yet.</p>
      ) : (
        <ul className="bars">
          {items.map((it, i) => (
            <li key={it.key}>
              <span className="bar-label small">{it.key}</span>
              <span className="bar-track">
                <span className="bar-fill" style={{ width: `${widths[i]}%` }} />
              </span>
              <span className="num small">{it.count.toLocaleString()}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ScanHistory() {
  const fetcher = useCallback(() => api.scans(), []);
  const { data, error, refresh } = usePolling(fetcher, STATUS_POLL_MS);
  const [selected, setSelected] = useState<number[]>([]);
  const [viewing, setViewing] = useState<number | null>(null);
  const [compare, setCompare] = useState<CompareResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const scans = data?.scans ?? [];

  const runCompare = async () => {
    setErr(null);
    setViewing(null);
    try {
      // Ids grow with time, so the lower id is the older scan.
      const [older, newer] = [...selected].sort((x, y) => x - y);
      setCompare(await api.compareScans(older, newer));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  const remove = async (s: ScanSummary) => {
    try {
      await api.deleteScan(s.id);
      setSelected(selected.filter((x) => x !== s.id));
      if (viewing === s.id) setViewing(null);
      refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <>
      <Panel
        title="Scan history"
        aside={
          <span className="panel-aside-row">
            <span className="small muted">Run scans on the Network page. Select two to compare.</span>
            <button type="button" className="btn small-btn primary" disabled={selected.length !== 2} onClick={runCompare}>
              Compare
            </button>
          </span>
        }
      >
        {(error || err) && <Banner tone="warning">{err ?? error}</Banner>}
        {data && scans.length === 0 ? (
          <EmptyState>
            No saved scans yet. Every scan you run on the <a href="#/network">Network page</a> is saved here with its security findings, so
            you can compare a host over time.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th aria-label="Select" />
                  <th>When</th>
                  <th>Target</th>
                  <th className="numeric">Open ports</th>
                  <th>Findings</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {scans.map((s) => (
                  <tr key={s.id} className={viewing === s.id ? "selected" : ""}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Select scan ${s.id}`}
                        checked={selected.includes(s.id)}
                        onChange={() => setSelected(toggleCapped(selected, s.id, 2))}
                      />
                    </td>
                    <td className="num nowrap" title={new Date(s.time).toLocaleString()}>
                      {formatRelative(s.time)}
                    </td>
                    <td className="mono break">{s.target}</td>
                    <td className="numeric num">{s.openPorts}</td>
                    <td>
                      {s.findings === 0 ? (
                        <span className="muted">none</span>
                      ) : (
                        <StatusPill tone={findingTone(s.worst ?? "info")}>{`${s.findings}, worst ${s.worst}`}</StatusPill>
                      )}
                    </td>
                    <td>
                      <div className="row-actions">
                        <button
                          type="button"
                          className="btn small-btn"
                          onClick={() => {
                            setCompare(null);
                            setViewing(s.id);
                          }}
                        >
                          View
                        </button>
                        <a className="btn small-btn" href={api.reportUrl(s.id)} target="_blank" rel="noreferrer">
                          Report
                        </a>
                        <button type="button" className="btn small-btn" onClick={() => remove(s)}>
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {viewing != null && <ScanDetail key={viewing} id={viewing} onClose={() => setViewing(null)} />}
      {compare && <CompareView data={compare} onClose={() => setCompare(null)} />}
    </>
  );
}

/** A saved scan's security view; polls while CVE lookups are running. */
export function ScanDetail({ id, onClose }: { id: number; onClose?: () => void }) {
  const [scan, setScan] = useState<ScanResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let stop = false;
    let timer: number | undefined;
    const load = async () => {
      try {
        const r = await api.getScan(id);
        if (stop) return;
        setScan(r);
        if (r.security.pendingLookups > 0) timer = window.setTimeout(load, PENDING_POLL_MS);
      } catch (e) {
        if (!stop) setErr(e instanceof Error ? e.message : String(e));
      }
    };
    load();
    return () => {
      stop = true;
      window.clearTimeout(timer);
    };
  }, [id]);
  return (
    <Panel
      title={scan ? `Scan #${id}: ${scan.report.target.raw}` : `Scan #${id}`}
      aside={
        <span className="panel-aside-row">
          <a className="btn small-btn" href={api.reportUrl(id)} target="_blank" rel="noreferrer">
            Open report
          </a>
          <a className="btn small-btn" href={api.reportUrl(id, true)}>
            Download
          </a>
          {onClose && (
            <button type="button" className="btn small-btn" onClick={onClose}>
              Close
            </button>
          )}
        </span>
      }
    >
      {err && <Banner tone="warning">{err}</Banner>}
      {scan && <SecurityFindings security={scan.security} />}
    </Panel>
  );
}

function CompareView({ data, onClose }: { data: CompareResponse; onClose: () => void }) {
  const d = data.diff;
  const list = (xs: number[]) => (xs.length ? xs.join(", ") : "none");
  return (
    <Panel
      title={`Changes from scan #${data.from.id} to #${data.to.id}`}
      aside={
        <button type="button" className="btn small-btn" onClick={onClose}>
          Close
        </button>
      }
    >
      <p>
        <strong>{d.summary}</strong>{" "}
        <span className="small muted">
          {new Date(data.from.time).toLocaleString()} → {new Date(data.to.time).toLocaleString()}
        </span>
      </p>
      {d.other.map((o) => (
        <Banner key={o} tone="info">
          {o}
        </Banner>
      ))}
      <KeyValue
        items={[
          ["Newly open ports", list(d.openedPorts)],
          ["Closed ports", list(d.closedPorts)],
          ...(d.serviceChanges.map((c) => [`Port ${c.port}`, `${c.before} → ${c.after}`]) as [string, string][]),
          ...(d.changedFindings.map((c) => ["Changed", `${c.title}: ${c.before} → ${c.after}`]) as [string, string][]),
        ]}
      />
      {d.newFindings.length > 0 && (
        <>
          <h3 className="chart-title">New findings</h3>
          {d.newFindings.map((f) => (
            <FindingCard key={f.id} f={f} />
          ))}
        </>
      )}
      {d.resolvedFindings.length > 0 && (
        <>
          <h3 className="chart-title">Resolved</h3>
          <ul className="resolved">
            {d.resolvedFindings.map((f) => (
              <li key={f.id} className="tone-text-good">
                {f.title}
              </li>
            ))}
          </ul>
        </>
      )}
    </Panel>
  );
}

type Tab = "cves" | "kev" | "advisories";
const SEV_FILTERS = ["critical", "high", "medium", "low"] as const;

function IntelBrowser() {
  const [tab, setTab] = useState<Tab>("cves");
  return (
    <Panel
      title="Browse intelligence"
      aside={
        <div className="chips" role="tablist">
          {(
            [
              ["cves", "Recent CVEs"],
              ["kev", "Known exploited"],
              ["advisories", "CISA advisories"],
            ] as [Tab, string][]
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={tab === k}
              className={`chip ${tab === k ? "on" : ""}`}
              onClick={() => setTab(k)}
            >
              {label}
            </button>
          ))}
        </div>
      }
    >
      {tab === "cves" && <CVEBrowser />}
      {tab === "kev" && <KEVBrowser />}
      {tab === "advisories" && <AdvisoryList />}
    </Panel>
  );
}

function CVEBrowser() {
  const [sev, setSev] = useState<string[]>(["critical", "high"]);
  const [q, setQ] = useState("");
  const [cwe, setCwe] = useState("");
  const [days, setDays] = useState(30);
  const [kevOnly, setKevOnly] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const [data, setData] = useState<CVEListResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    const p = new URLSearchParams({ limit: String(limit), days: String(days) });
    if (sev.length) p.set("severity", sev.join(","));
    if (q.trim()) p.set("q", q.trim());
    if (cwe.trim()) p.set("cwe", cwe.trim());
    if (kevOnly) p.set("kev", "1");
    const t = window.setTimeout(() => {
      api
        .intelCVEs(p)
        .then((r) => {
          setData(r);
          setErr(null);
        })
        .catch((e) => setErr(e instanceof Error ? e.message : String(e)));
    }, 250);
    return () => window.clearTimeout(t);
  }, [sev, q, cwe, days, kevOnly, limit]);

  return (
    <>
      <div className="filters">
        <input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search product, vendor or CVE id"
          aria-label="Search CVEs"
          className="grow"
        />
        <input
          type="text"
          value={cwe}
          onChange={(e) => setCwe(e.target.value)}
          placeholder="CWE, e.g. CWE-79"
          aria-label="Filter by CWE"
          className="cwe-input"
        />
        <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Published within">
          {[7, 14, 30, 60, 120].map((d) => (
            <option key={d} value={d}>
              last {d} days
            </option>
          ))}
        </select>
        <div className="chips" role="group" aria-label="Severity">
          {SEV_FILTERS.map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={sev.includes(s)}
              className={`chip ${sev.includes(s) ? "on" : ""}`}
              onClick={() => setSev(sev.includes(s) ? sev.filter((x) => x !== s) : [...sev, s])}
            >
              {s}
            </button>
          ))}
        </div>
        <label className="small check-inline">
          <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> Known exploited only
        </label>
      </div>
      {err && <Banner tone="warning">{err}</Banner>}
      {data && (
        <>
          <p className="small muted">
            {data.total.toLocaleString()} matching CVE{data.total === 1 ? "" : "s"} published in the last {data.days} days. Only CVEs inside
            the window set in Settings are kept locally.
          </p>
          {data.cves.length === 0 ? (
            <EmptyState>No CVEs match. If the feeds haven't synced yet, check the status above.</EmptyState>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Published</th>
                    <th>Severity</th>
                    <th className="numeric">CVSS</th>
                    <th>Description</th>
                  </tr>
                </thead>
                <tbody>
                  {data.cves.map((c) => (
                    <tr key={c.id}>
                      <td className="mono nowrap">
                        <a href={`https://nvd.nist.gov/vuln/detail/${c.id}`} target="_blank" rel="noreferrer">
                          {c.id}
                        </a>
                        {c.kev && <div className="tone-text-critical small">exploited</div>}
                      </td>
                      <td className="num nowrap">{new Date(c.published).toLocaleDateString(undefined, { timeZone: "UTC" })}</td>
                      <td>
                        <StatusPill tone={findingTone(c.severity)}>{c.severity || "unscored"}</StatusPill>
                      </td>
                      <td className="numeric num">{formatScore(c.score)}</td>
                      <td className="small">
                        {c.description}
                        {c.cwes && c.cwes.length > 0 && <div className="muted">{c.cwes.join(", ")}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data.cves.length < data.total && (
            <button type="button" className="btn small-btn" onClick={() => setLimit(Math.min(limit + PAGE, 200))} disabled={limit >= 200}>
              {limit >= 200 ? "Narrow the filters to see more" : "Show more"}
            </button>
          )}
        </>
      )}
    </>
  );
}

function KEVBrowser() {
  const [q, setQ] = useState("");
  const [ransomware, setRansomware] = useState(false);
  const [days, setDays] = useState(0);
  const [data, setData] = useState<KEVListResponse | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    const p = new URLSearchParams({ limit: "100" });
    if (q.trim()) p.set("q", q.trim());
    if (ransomware) p.set("ransomware", "1");
    if (days > 0) p.set("days", String(days));
    const t = window.setTimeout(() => {
      api
        .intelKEV(p)
        .then((r) => {
          setData(r);
          setErr(null);
        })
        .catch((e) => setErr(e instanceof Error ? e.message : String(e)));
    }, 250);
    return () => window.clearTimeout(t);
  }, [q, ransomware, days]);
  return (
    <>
      <div className="filters">
        <input
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Search vendor, product or CVE id"
          aria-label="Search KEV"
          className="grow"
        />
        <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Added within">
          <option value={0}>all time</option>
          {[30, 90, 365].map((d) => (
            <option key={d} value={d}>
              added in the last {d} days
            </option>
          ))}
        </select>
        <label className="small check-inline">
          <input type="checkbox" checked={ransomware} onChange={(e) => setRansomware(e.target.checked)} /> Used in ransomware
        </label>
      </div>
      {err && <Banner tone="warning">{err}</Banner>}
      {data && (
        <>
          <p className="small muted">
            {data.total.toLocaleString()} entr{data.total === 1 ? "y" : "ies"}, newest first. CISA adds a vulnerability here once there is
            evidence of exploitation in the wild.
          </p>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Added</th>
                  <th>CVE</th>
                  <th>Vendor / product</th>
                  <th>Vulnerability</th>
                  <th>Required action</th>
                </tr>
              </thead>
              <tbody>
                {data.kev.map((k) => (
                  <tr key={k.cve}>
                    <td className="num nowrap">{new Date(k.dateAdded).toLocaleDateString(undefined, { timeZone: "UTC" })}</td>
                    <td className="mono nowrap">
                      <a href={`https://nvd.nist.gov/vuln/detail/${k.cve}`} target="_blank" rel="noreferrer">
                        {k.cve}
                      </a>
                      {k.ransomware && <div className="tone-text-critical small">ransomware</div>}
                    </td>
                    <td>
                      {k.vendor} <span className="muted">{k.product}</span>
                    </td>
                    <td className="small">
                      <strong>{k.name}</strong>
                      <div>{k.description}</div>
                    </td>
                    <td className="small">
                      {k.action}
                      <div className="muted">due {new Date(k.dueDate).toLocaleDateString(undefined, { timeZone: "UTC" })}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}

function AdvisoryList() {
  const fetcher = useCallback(() => api.intelAdvisories(), []);
  const { data, error } = usePolling(fetcher, 5 * 60_000);
  if (error) return <Banner tone="warning">{error}</Banner>;
  if (!data) return null;
  if (data.advisories.length === 0) return <EmptyState>No advisories yet. They appear after the first sync.</EmptyState>;
  return (
    <ul className="advisories">
      {data.advisories.map((a) => (
        <li key={a.link}>
          <a href={a.link} target="_blank" rel="noreferrer">
            {a.title}
          </a>
          <span className="small muted">
            {" "}
            · {a.published ? new Date(a.published).toLocaleDateString(undefined, { timeZone: "UTC" }) : ""}
          </span>
          {a.summary && <p className="small">{a.summary}</p>}
        </li>
      ))}
    </ul>
  );
}
