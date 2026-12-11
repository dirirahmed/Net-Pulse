# Net-Pulse architecture

This document explains how Net-Pulse is put together: the processes and goroutines that run, how data moves from a sensor or a socket to the dashboard, where it is stored, and the design decisions behind it. The [README](README.md) covers what the product does and how to use it.

Net-Pulse is one Go binary with two modes:

- `netpulse scan <target>` runs the network diagnostics engine once and prints a report.
- `netpulse serve` runs a long-lived agent that monitors the PC and its network targets, analyses what it measures, and serves a React dashboard and a JSON API on `127.0.0.1:8787`.

About 12,500 lines of Go and 5,200 lines of TypeScript, with 271 Go test functions and 47 frontend tests.

## Contents

- [Package map](#package-map)
- [Runtime: what runs in `serve`](#runtime-what-runs-in-serve)
- [Data flow 1: telemetry](#data-flow-1-telemetry)
- [Data flow 2: network monitoring](#data-flow-2-network-monitoring)
- [Data flow 3: on-demand scan and security analysis](#data-flow-3-on-demand-scan-and-security-analysis)
- [Data flow 4: vulnerability intelligence](#data-flow-4-vulnerability-intelligence)
- [Data flow 5: Ask Pulse](#data-flow-5-ask-pulse)
- [Storage](#storage)
- [HTTP layer](#http-layer)
- [Frontend](#frontend)
- [Security model](#security-model)
- [Design decisions and trade-offs](#design-decisions-and-trade-offs)
- [Testing strategy](#testing-strategy)

## Package map

```
cmd/netpulse            main: dispatches `scan`, `serve`, `version`
internal/
  agent                 `serve`: flags, wiring, goroutine lifecycle, graceful shutdown
  cli                   `scan`: flags, text and JSON rendering

  ── measuring ──────────────────────────────────────────────────────────────
  collector             CPU, memory, GPU, disk, network, process telemetry (PDH/DXGI on Windows)
  monitor               sampling loop, 30-minute ring buffer, downsampling to SQLite
  probe                 dns, port scan, tcp, tls, http probes + error classification
  engine                target parsing; runs probes into one result.Report
  safety                guard that refuses loopback, LAN and metadata targets
  netwatch              scheduled target checks, on-demand scans, banner grabs
  fingerprint           identifies software and versions from banners and HTTP headers

  ── understanding ─────────────────────────────────────────────────────────
  analyzer              health score, alert state machine, performance analysis
  intel                 NVD / CISA KEV / CISA advisories client, sync service, version matching
  security              tiered security findings for a scan; scan-to-scan diff
  report                standalone HTML security report (html/template)
  ai                    optional Anthropic API client (Ask Pulse)

  ── serving and keeping ───────────────────────────────────────────────────
  api                   HTTP handlers, middleware, response types (dto.go)
  storage               SQLite schema, migrations, queries, retention
  config                JSON config: defaults, validation, atomic save
  models, result        plain data types shared across layers
web/                    React + TypeScript dashboard, embedded into the binary with go:embed
```

Dependencies point one way: measuring packages know nothing about analysis, and analysis packages know nothing about HTTP. `api` is the only package that sees everything, and it depends on small interfaces (`Source`, `Network`, `Intel`, `ScanStore`, `Assistant`) rather than on concrete types. That is what lets every handler be tested with fakes and no hardware, network or database.

```
 cli ──▶ engine ──▶ probe ──▶ result          (the diagnostics engine never prints)
                      ▲
 netwatch ────────────┘──▶ fingerprint
 security ──▶ fingerprint, intel (interface), result
 report   ──▶ security, result, models
 api ──▶ analyzer, netwatch, security, report, ai, intel (interfaces)
 agent ──▶ everything (wiring only)
```

## Runtime: what runs in `serve`

`agent.Run` builds the pieces and starts four long-lived goroutines, all tied to one context that is cancelled on Ctrl+C or SIGTERM:

| Goroutine | Package | Wakes up | Does |
| --- | --- | --- | --- |
| Monitor | `monitor` | every `sampleIntervalSeconds` (2 s) | collects a snapshot, evaluates alerts, buffers samples, writes averaged history rows |
| Network watcher | `netwatch` | per target, every `checkIntervalSeconds` | checks targets, records results, raises network alerts |
| Intel service | `intel` | every minute, plus on demand | refreshes feeds that are due; a second worker runs per-product CVE lookups |
| HTTP server | `api` | per request | serves the API and the embedded dashboard |

Shutdown waits for each goroutine to return before closing the database, so no write is cut off half way.

Startup order matters in two places. The port is bound **before** the database is opened, so a second instance fails fast without touching the first one's data. And if the database can't be opened, the agent still starts: live data, scans and analysis keep working, and history-backed features report themselves unavailable.

## Data flow 1: telemetry

```
collector (PDH, DXGI, gopsutil) ──▶ Snapshot ──▶ monitor ──▶ ring buffer (30 min, full resolution)
                                                    │                 │
                                                    │                 ├─▶ analyzer: health score, alerts
                                                    │                 └─▶ /api/system, short ranges
                                                    └─▶ every 10 s: one averaged row (+ peaks) ─▶ SQLite samples
```

Each collector runs inside a guard that turns errors and panics into a per-component status, so a missing sensor becomes a `null` field with a reason instead of a crash. "Unavailable" is never reported as zero.

## Data flow 2: network monitoring

`netwatch` checks each configured target on its own schedule with the same engine as `netpulse scan` (DNS, TCP, TLS, HTTP). Each check is classified as up, degraded or down with a reason code, stored in `net_checks`, and fed to the alert rules (unreachable after N failures, slow, certificate expiring). Every outbound dial goes through `safety`'s guard.

## Data flow 3: on-demand scan and security analysis

This is the path behind the Network page's **Run scan** button.

```
POST /api/scan
   │
   ▼
netwatch.Scan ── engine + probes (DNS, ports, TCP, TLS, HTTP), all through the guard
   │
   ├─▶ fingerprint.Grab: reads the first bytes each open port sends (SSH, FTP, SMTP, POP3, IMAP, MySQL)
   │    and fingerprint.FromHTTP: reads Server / X-Powered-By headers
   │
   ▼
ScanOutcome { Report, Services }
   │
   ▼
security.Analyze ── exposure rules (open risky ports)
                 ── configuration rules (TLS validity and expiry, plain HTTP, version disclosure)
                 ── version rules: product CPE ─▶ intel.ProductCVEs ─▶ local version-range match ─▶ KEV lookup
   │
   ▼
security.Report { Findings (tiered), Services, Notes, PendingLookups }
   │
   ├─▶ storage.SaveScan (scans table; owner-scoped)
   └─▶ response { id, saved, report, security }
```

**Findings are tiered by evidence strength**, and the tier is part of the data, not just the UI:

| Tier | Meaning | Can say |
| --- | --- | --- |
| `exposure` | a risky service is reachable (RDP, SMB, databases, Docker API…) | "reachable", never "vulnerable" |
| `configuration` | measured directly: certificate invalid or expiring, plain HTTP, version disclosed | stated as fact |
| `version_match` | the announced version is inside a CVE's affected range | "may be affected"; distributions backport fixes without changing the version string |
| `known_exploited` | a version match on a CVE in CISA's KEV catalog | urgent to verify; still not confirmed for this host |

Rules that shaped this design:

- **No version, no CVE finding.** A product without an announced version is noted as "could not be checked" rather than matched against every CVE for that product.
- **Banner grabbing is passive.** Net-Pulse only reads what a service volunteers on connect (or in HTTP headers). It sends nothing and never attempts exploitation or authentication.
- **Saved scans are re-analysed on read.** A scan stores the raw report and identified services, not the findings. Opening it later runs `security.Analyze` again against current intel, so a CVE published after the scan shows up, and the stored summary counts are updated.
- **Lookups don't block the scan.** If a product's CVEs haven't been fetched yet, the scan returns immediately with `pendingLookups > 0`. The UI polls `GET /api/scans/{id}` until the lookup worker finishes.

`security.Compare` diffs two snapshots of a scan: ports opened or closed (only ports both scans looked at), service and version changes, new, resolved and changed findings, and TLS or HTTP changes. `report.Render` turns a scan, its findings, the diff against the previous scan of the same host and a device summary into a self-contained HTML page with print CSS and no scripts.

## Data flow 4: vulnerability intelligence

Off by default, because it is outbound traffic. When `intel.enabled` is on, `intel.Service` keeps a local copy of three public sources:

| Source | Endpoint | Refresh | Stored in |
| --- | --- | --- | --- |
| CISA Known Exploited Vulnerabilities | JSON feed | every `refreshHours` | `intel_kev` |
| NIST NVD CVE API 2.0 | CVEs published in the last `cveDays` | every `refreshHours` | `intel_cves` |
| CISA advisories | RSS | every `refreshHours` | `intel_advisories` |
| NVD per-product lookups | `virtualMatchString=cpe:2.3:a:vendor:product` | per product, cached 24 h | `intel_products`, `intel_product_cves` |

Per-source state (last attempt, last success, error, item count) lives in `intel_sources` and is what the Security page shows. A failed refresh keeps the last good data and the last success time, and the source is retried after 15 minutes.

The NVD allows 5 requests per 30 seconds without an API key and 50 with one, so the client spaces requests 6 s apart, or 1 s when `NVD_API_KEY` is set. It pages at 2,000 results and splits long date ranges into the API's 120-day maximum. `403`, `429` and `503` are treated as rate limiting and back off. The key is read from the environment only; it is never written to the config file, logged or sent to the browser.

**Version matching happens locally.** NVD returns each CVE's vulnerable configurations as CPE match criteria (a specific version, or a range with start/end and inclusive/exclusive bounds). `intel.CPEMatch.Affects` compares the detected version against those, token by token (`8.2p1` → `8`, `2`, `p`, `1`). An unbounded `*` criterion never matches, and an empty detected version never matches; both would produce a finding for every version ever released.

## Data flow 5: Ask Pulse

`POST /api/ai/ask` runs a fresh performance analysis, builds an `ai.Context` and sends it with the question to the Anthropic Messages API. The context holds the analysis, health, alerts, hardware summary, top processes, monitored targets by name, and the last three saved security scans, each re-analysed like the Security page does.

Two things keep answers honest:

- **Redaction before the model.** Hostname, file paths, monitored addresses and raw error text are removed. Scanned hosts become "Host A", "Host B"; banners, URLs and evidence strings are dropped and only generic titles, explanations and fixes are sent.
- **Grounding rules in the system prompt.** Every statement must come from the data. For security, the model is told what each tier allows it to claim: an open port is not a vulnerability, a version match means "may be affected", it never says a host is compromised, and it never mentions a CVE that isn't in the data. A test fails if these rules disappear from the prompt.

## Storage

One SQLite file (`history.db`) through `ncruces/go-sqlite3`, a pure-Go WebAssembly build, so Windows needs no C compiler or DLL. The schema is versioned (currently 3) and upgrades in place.

| Table | Holds | Retention |
| --- | --- | --- |
| `samples` | 10-second averaged telemetry with CPU/GPU peaks | `retentionDays` |
| `disk_usage` | drive fill level, once a minute | `retentionDays` |
| `alerts` | alert records | resolved ones after `retentionDays` |
| `net_checks` | one row per target check | `retentionDays` |
| `scans` | saved scans: summary columns + raw report and services as JSON, with an `owner` column | `retentionDays` |
| `intel_*` | CVEs, KEV, advisories, product lookups, source status | replaced on refresh; CVEs older than `cveDays` pruned unless a product lookup still references them |

Storage choices: summary columns are real columns so lists and sorting are cheap; bulky, schema-free data (a scan's report, a CVE's configurations) is JSON in a `data` column so the schema doesn't chase upstream formats. `LIKE` searches escape user input, and ID lists are batched to stay under SQLite's parameter limit.

## HTTP layer

Each request passes through this middleware chain:

```
recoverer ─▶ localOnly ─▶ visitor ─▶ securityHeaders ─▶ mux
```

- `recoverer` turns a handler panic into a 500 with a log line.
- `localOnly` rejects requests whose `Host` header isn't a loopback name, which blocks DNS-rebinding pages. It's skipped in demo mode, which runs behind a public hostname.
- `visitor` (demo mode only) gives each browser a random `np_visitor` cookie, used as the `owner` of saved scans, so visitors of the public demo never see each other's scans. Locally the owner is empty: one user, one machine.
- `securityHeaders` sets a strict CSP, `nosniff`, `X-Frame-Options: DENY` and `no-referrer`. The HTML report gets an even stricter CSP (`default-src 'none'`) because it renders text that came from scanned servers.

Response types live in `api/dto.go`, separate from internal types, so the JSON contract changes only on purpose. Every write endpoint requires `Content-Type: application/json`, which a cross-site form cannot send.

## Frontend

React 19 + TypeScript built by Vite into `web/dist`, embedded into the binary. There is no UI framework and no chart library: charts are hand-written SVG, and the only runtime dependencies are `react` and `react-dom`.

- `services/api.ts` is the typed client; `types/api.ts` mirrors `dto.go` field for field.
- Pages poll with `usePolling`, which pauses while the tab is hidden.
- Pure logic (formatting, sorting, chart math, severity tones, diff helpers) lives in `lib/` and is unit-tested without a DOM.
- Routing is hash-based (`#/security`), so the embedded file server needs no rewrite rules beyond an SPA fallback.

## Security model

Net-Pulse runs with the user's privileges and listens on loopback, so the main threats are other web pages in the user's browser and the data that comes back from scanned hosts:

| Threat | Defence |
| --- | --- |
| A web page calls `localhost:8787` | loopback bind, `Host` check (DNS rebinding), no CORS, JSON-only writes |
| A page or user scans the LAN or cloud metadata through the agent | `safety` guard on every dial, including banner grabs; private targets need an explicit opt-in |
| A scanned server sends hostile text (banner, header, certificate) | control characters stripped, length capped, `html/template` escaping in the report, report CSP with no scripts |
| Hostile or huge upstream feeds | HTTPS endpoints, 64 MB response cap, rejected CVEs dropped, advisory links limited to `https://` and their HTML stripped |
| Secrets | `ANTHROPIC_API_KEY` and `NVD_API_KEY` are read from the environment only, never stored, logged or returned |
| Public demo | read-only settings and intel, private targets always blocked, 64-port cap, shared scan rate limit, per-visitor scan history |

## Design decisions and trade-offs

- **Tiers instead of a single "vulnerable" flag.** Version strings are evidence, not proof. Separating exposure, configuration, version match and known-exploited lets the UI, the report and the AI each say exactly as much as the data supports.
- **Local copy of the feeds instead of live queries per scan.** Scans stay fast and work offline once synced, the NVD rate limit is respected, and the Security page can show trends without hammering the API. The cost is a first sync of about a minute without an API key.
- **Re-analyse on read instead of storing findings.** Findings improve as intel improves, and changing a rule updates every saved scan. The cost is a little CPU per view, which is negligible at single-user scale.
- **SQLite and one binary** over a database server: nothing to install, and a single file to back up or delete.
- **The engine is a library.** `netpulse scan` and the agent share one implementation, so a probe fixed for one is fixed for both.
- **No exploitation, no authentication attempts, no packet capture.** Net-Pulse observes what's offered. That keeps it safe to point at your own services and keeps the claims it makes defensible.

## Testing strategy

- **Interfaces at the seams.** `api` tests use fake sources, networks, intel and stores. `intel` tests use an in-memory store and an `httptest` NVD that checks paging, request spacing, the API-key header and rate-limit handling.
- **Real sockets where it matters.** Probe, netwatch and fingerprint tests run real loopback listeners (an SSH-like banner, a MySQL handshake, HTTP and TLS servers with test certificates) and check that the guard is used.
- **Real data shapes.** NVD, KEV and RSS parsers are tested against fixtures in the upstream formats, including rejected CVEs and the CVSS version priority.
- **Storage against real SQLite** in temp directories: schema upgrades from version 1, owner scoping, LIKE escaping, pruning that keeps referenced CVEs.
- **CI on Windows and Linux** (`.github/workflows/ci.yml`): frontend typecheck, tests and build; `go vet` and `go test` on both; `gofmt` and `-race` on Linux.
