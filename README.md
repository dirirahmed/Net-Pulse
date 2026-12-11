# Net-Pulse

Net-Pulse is a local system-health, performance, network-diagnostics and security-analysis tool in one Go binary.

- **`netpulse serve`** runs a small agent that collects CPU, memory, GPU, disk, network and process telemetry, scores system health with transparent rules, raises threshold-based alerts, explains performance problems, and serves a React dashboard at `http://127.0.0.1:8787`.
- **`netpulse scan <target>`** runs the network diagnostics engine once from the command line: DNS, port scan, TCP, a verifying TLS handshake and HTTP, with structured JSON output.
- **Security analysis** identifies the software behind open ports from their banners, checks it against a local copy of the NIST NVD and CISA's Known Exploited Vulnerabilities catalog, and reports tiered findings that separate "reachable" from "possibly vulnerable" from "known exploited". Scans are saved, can be compared over time and export as an HTML/PDF report.

Both share one codebase: the same engine that powers the CLI is a library the agent can call, and the agent's analysis and optional AI assistant ("Ask Pulse") sit on top of everything it measures.

**[Live demo](https://netpulse-demo-vv4p.onrender.com/)** · **[Download](https://github.com/dirirahmed/Net-Pulse/releases/latest)** · The demo monitors the small cloud server it runs on and is read-only; it sleeps when idle, so the first visit can take about a minute to load.

> **Telemetry stays on your machine by default.** The agent listens only on `127.0.0.1`. Its only outbound connections are to network targets you add or scan yourself and, if you enable them, the public vulnerability feeds and Ask Pulse. See [Privacy](#privacy).

For how the pieces fit together (goroutines, data flows, storage, security model and design trade-offs) see **[ARCHITECTURE.md](ARCHITECTURE.md)**.

![Dashboard](docs/screenshots/dashboard-dark-1440.png)

<details>
<summary>More screenshots</summary>

| Performance history | Processes |
| --- | --- |
| ![Performance](docs/screenshots/performance-dark-1440.png) | ![Processes](docs/screenshots/processes-light-1100.png) |
| **Alerts** | **Settings** |
| ![Alerts](docs/screenshots/alerts-dark-1440.png) | ![Settings](docs/screenshots/settings-dark-1440.png) |
| **Analysis** | |
| ![Analysis](docs/screenshots/analysis-dark-1440.png) | |

Mobile-width layout: [dashboard-light-390.png](docs/screenshots/dashboard-light-390.png)

</details>

_The screenshots were captured before PC Sentinel merged into Net-Pulse, so they still show the old name in the sidebar. They are real output from a Linux development VM (2 vCPU, no GPU, no temperature sensors) with an artificial CPU load running to trigger the alert, which is why GPU and temperature read "Unavailable"._

---

## Contents

- [Install](#install)
- [Live demo and deploying](#live-demo-and-deploying)
- [Quick start](#quick-start)
- [Features](#features)
- [Network diagnostics: `netpulse scan`](#network-diagnostics-netpulse-scan)
- [Network monitoring](#network-monitoring)
- [Security analysis](#security-analysis)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [How telemetry is collected](#how-telemetry-is-collected)
- [How health scoring works](#how-health-scoring-works)
- [Performance analysis](#performance-analysis)
- [Ask Pulse: AI assistant](#ask-pulse-ai-assistant)
- [Alerts](#alerts)
- [History and retention](#history-and-retention)
- [API overview](#api-overview)
- [Configuration](#configuration)
- [Setup](#setup)
- [Development](#development)
- [Testing](#testing)
- [Performance of the agent itself](#performance-of-the-agent-itself)
- [Reliability behaviour](#reliability-behaviour)
- [Limitations](#limitations)
- [Privacy](#privacy)
- [Roadmap](#roadmap)
- [Project history](#project-history)

## Install

Download the archive for your system from the [latest release](https://github.com/dirirahmed/Net-Pulse/releases/latest), unpack it and run the binary. The dashboard is built into it, so there is nothing else to install.

| System | File |
| --- | --- |
| Windows 10/11 x64 | `netpulse_<version>_windows_amd64.zip` |
| Linux x64 | `netpulse_<version>_linux_amd64.tar.gz` |
| Linux ARM64 (e.g. Raspberry Pi 4/5) | `netpulse_<version>_linux_arm64.tar.gz` |

```powershell
.\netpulse.exe serve          # dashboard on http://127.0.0.1:8787
.\netpulse.exe version
```

`SHA256SUMS.txt` in each release lists the archive checksums (`Get-FileHash .\netpulse_*.zip` on Windows, `sha256sum -c SHA256SUMS.txt` on Linux). The Windows binary isn't code-signed, so SmartScreen may warn on first run: choose **More info → Run anyway**. macOS isn't packaged yet; build it from source as below.

## Live demo and deploying

`netpulse serve -demo` runs Net-Pulse as a public, read-only showcase. It is what the hosted demo runs, from the repository's [`Dockerfile`](Dockerfile) and [`render.yaml`](render.yaml).

| In demo mode | Why |
| --- | --- |
| Listens on all interfaces, on `$PORT` when the platform sets one | Hosting platforms route traffic to that port |
| Any `Host` name is accepted | The demo is public; the DNS-rebinding check protects a *local* agent's data, and the demo serves none |
| Settings and monitored targets are read-only (`403`), and the config file is never written | Visitors can look, not reconfigure |
| `allowPrivateTargets` is forced off, whatever the config file says | A public page must never reach the host's private network or cloud metadata endpoints |
| On-demand scans: at most 10 a minute across all visitors, 64 ports each, one at a time | Keeps the demo from being used as a scanning service |
| Ask Pulse is off and the API key is never read | Nobody's API credit is spent by visitors |
| Fixed targets from [`deploy/demo-config.json`](deploy/demo-config.json), including a closed port and an expired certificate ([badssl.com](https://badssl.com)) | Shows outages, certificate findings and alerts without setup |
| A banner explains that the dashboard shows the server, not the visitor's PC | It is the server's CPU, memory and disks |

`GET /healthz` always answers `200` (unlike `/api/health`, which waits for the first sample), for platform health checks. In any mode the server now has read, write and idle timeouts.

**Deploy to Render (free).** In the Render dashboard choose **New → Blueprint**, pick this repository, and apply. Render builds the [`Dockerfile`](Dockerfile) and deploys it as the free web service in [`render.yaml`](render.yaml), redeploying on every push to `main`. On the free plan the service sleeps after 15 minutes without traffic and takes about a minute to wake on the next visit; its disk is temporary, so the demo's history starts over after each sleep or deploy. Render may ask for a card when creating the service.

**Run the image yourself:**

```bash
docker build -t netpulse .
docker run --rm -p 8080:8080 netpulse          # demo mode on http://localhost:8080
```

The image is multi-stage (Node builds the dashboard, Go builds a static binary with it embedded) and runs on `distroless/static` as a non-root user. Inside a container Net-Pulse monitors that container's host, so for your own PC use a [release binary](#install) instead.

## Quick start

```powershell
cd web; npm install; npm run build; cd ..      # build the dashboard (embedded into the binary)
go build -o bin\netpulse.exe .\cmd\netpulse

.\bin\netpulse.exe serve                      # agent + dashboard on http://127.0.0.1:8787
.\bin\netpulse.exe scan example.com           # one-off network diagnostics
.\bin\netpulse.exe help
```

`netpulse <target>` with no subcommand is shorthand for `scan`, so the pre-merge `net-pulse example.com` form still works.

## Features

**System monitoring (`netpulse serve`)**

- **Dashboard.** Overall health score with per-category breakdown, active alerts, live tiles for CPU, memory, GPU, network and disk with 5-minute sparklines, per-core CPU load, drive capacity with low-space warnings, GPU adapter details, uptime, and the agent's own footprint.
- **CPU.** Total and per-core utilization, model, physical cores and threads, base clock, current clock (Windows: Task Manager-style effective speed), temperature where a sensor is readable, plus 5-minute peak and average.
- **Memory.** Total, used, available and percent used, with history and peak.
- **GPU.** A vendor-neutral path on Windows: adapter name, vendor, utilization, per-engine utilization (3D, Copy, Video Decode, …), and dedicated memory used and total. Temperature comes from `nvidia-smi` when it is installed; otherwise it shows as unavailable.
- **Disks.** Every local drive's capacity, used, free and percent, read/write throughput, and warning/critical badges when free space runs low. SSD health/SMART is **not** reported.
- **Network throughput.** Download and upload rates, cumulative totals, and history. Only interface byte counters are read; packets are never inspected.
- **Processes.** Name, PID, CPU %, memory, executable path (when accessible) and status, with sorting and search. Read-only: terminating processes is deliberately **not** supported.
- **Performance page.** Historical charts for CPU, memory, GPU, temperatures, network, disk I/O and drive fill level over 5m / 15m / 30m / 1h / 6h / 24h / 7d, with average and peak for the selected range and a hover crosshair and tooltip.
- **Network page.** Add and remove monitored targets, see each one's status, response-time sparkline, 24-hour uptime and certificate expiry at a glance, drill into response-time and availability charts over 5m–7d with the last checks and their errors, and run on-demand diagnostics (DNS, ports, TCP, TLS, HTTP) with the full report shown as cards. A scanned host can be turned into a monitored target with one click.
- **Network monitoring.** Hosts and URLs you configure are checked on a schedule with the diagnostics engine (DNS, TCP, TLS, HTTP), classified as up / degraded / down, stored with their timings, and alerted on when they go down, get slow, or their TLS certificate nears expiry. See [Network monitoring](#network-monitoring).
- **Security page.** Status of the vulnerability feeds with a manual sync, 30-day trends (new CVEs by week and severity, most common weaknesses, vendors added to the exploited list), browsable recent CVEs, known exploited vulnerabilities and CISA advisories with search and filters, and the scan history with compare, report and delete. See [Security analysis](#security-analysis).
- **Alerts.** Deterministic rules with sustain periods, hysteresis and cooldowns, shown with severity, timestamp, component and reason, plus stored alert history.
- **Analysis.** Rule-based findings with evidence, explanations and recommendations, plus the optional Ask Pulse assistant. See [Performance analysis](#performance-analysis).
- **Settings.** Refresh interval, history resolution and retention, alert cooldown, all thresholds, network monitoring (private targets, check interval, alerting and certificate thresholds), and theme (dark / light / system), editable in the UI and saved to a JSON config file.
- **Single binary.** The built frontend is embedded in the Go executable with `go:embed`.

**Network diagnostics (`netpulse scan`)**

- **DNS** - resolved addresses, CNAME, lookup duration, and a classified error when resolution fails or times out.
- **Port scanning** - configurable port lists and ranges, scanned by a fixed worker pool; each port reports open / closed / timeout / error plus connect time, mapped to its usual service.
- **TCP** - a real connection to the target port with duration, local/remote addresses and a classified failure reason.
- **TLS** - a real, *verifying* handshake: negotiated version and cipher, ALPN, the certificate chain, expiry, and whether validation succeeded. Verification is never disabled to make a probe look successful.
- **HTTP/HTTPS** - status code, total duration, time to first byte, the redirect chain, interesting response headers, and classified transport errors.

**Security analysis (dashboard scans)**

- **Service identification** - reads the banner each open port volunteers (SSH, FTP, SMTP, POP3, IMAP, MySQL/MariaDB) and the `Server` / `X-Powered-By` headers, and maps them to product, version and CPE with a confidence level. Nothing is sent to the service.
- **Tiered findings** - exposure (risky service reachable), configuration (certificate, plain HTTP, version disclosure), version match (announced version inside a CVE's affected range) and known exploited (a match on CISA's KEV list), each with evidence, an explanation and a fix.
- **Scan history and compare** - every dashboard scan is saved and re-analysed against current CVE data when opened; two scans can be diffed for opened and closed ports, version changes and new or resolved findings.
- **Report** - a self-contained HTML report per scan (no scripts, print-ready), including changes since the previous scan of the same host and a device summary. Save it as PDF from the browser's print dialog.

## Network diagnostics: `netpulse scan`

A standard `ping` only tells you whether a machine is on. `netpulse scan` tells you whether the *services* on it actually work: whether the name resolves, whether the port accepts a connection, whether the TLS certificate is valid, and whether the web server answers.

The networking code produces structured results and never prints anything (`internal/engine` → `internal/probe` → `internal/result`); the CLI in `internal/cli` only renders them. That is what lets the same engine back the agent's API.

```bash
go run ./cmd/netpulse scan example.com
go run ./cmd/netpulse scan https://example.com/health
go run ./cmd/netpulse scan -checks dns,tls -ports 443,8443 example.com
go run ./cmd/netpulse scan -json 1.1.1.1 > scan.json
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-ports` | `default` | `default`, `all`, or a list like `22,80,443,8000-8010` |
| `-checks` | `all` | any of `dns,ports,tcp,tls,http` |
| `-concurrency` | `100` | maximum simultaneous port connections |
| `-timeout` | `2s` | TCP connect timeout per port |
| `-dns-timeout` | `3s` | DNS lookup timeout |
| `-tls-timeout` | `5s` | TLS handshake timeout |
| `-http-timeout` | `10s` | HTTP request timeout |
| `-total-timeout` | `60s` | budget for the whole scan |
| `-method` | `GET` | HTTP method |
| `-follow` | `true` | follow redirects |
| `-max-redirects` | `10` | redirect limit |
| `-json` | `false` | emit the structured report instead of text |
| `-show-closed` | `false` | list closed and filtered ports too |

Targets can be `8.8.8.8`, `example.com`, `example.com:8443`, `[::1]:443` or a full `https://` URL. Running `scan` with no target keeps the V1 behaviour and scans `8.8.8.8`.

### Scanning untrusted targets

The CLI assumes you own what you point it at, so it does no checking. Anything that takes a target from someone else cannot assume that, and `internal/safety` exists for those callers:

```go
guard := &safety.Guard{}
if err := guard.CheckTarget(ctx, target.Host); err != nil {
    return err // loopback, private, link-local, reserved, or a local hostname
}

opts := engine.DefaultOptions()
opts.Dialer = guard.Dialer()   // enforced again at connect time
report := engine.Run(ctx, target, opts)
```

Two checks, because neither is enough alone. `CheckTarget` resolves the name and refuses it if *any* answer is reserved. `Dialer` re-checks inside `net.Dialer.Control`, which runs after resolution with the address the kernel is about to connect to; that is what catches a name resolving differently the second time, and redirects pointing at internal hosts. Every probe dials through whatever dialer it is handed, so setting `Options.Dialer` once covers ports, TCP, TLS and HTTP together. Setting `AllowPrivate` turns both checks off.

## Network monitoring

`netpulse serve` checks every target in `network.targets` every `checkIntervalSeconds` (default 60 s) using the same engine as `netpulse scan`: DNS, a TCP connection to the target's port, a verifying TLS handshake on TLS ports or `https://` URLs, and an HTTP request on HTTP ports or URLs. Port scans are not part of scheduled checks. Targets are added and removed on the dashboard's **Network** page, through the API (`POST /api/targets`, `DELETE /api/targets/{id}`), or in `config.json`:

```json
"network": {
  "allowPrivateTargets": false,
  "targets": [
    { "id": "site", "name": "My site", "target": "https://example.com/health" },
    { "id": "dns",  "name": "Cloudflare DNS", "target": "1.1.1.1:53" }
  ]
}
```

Each check is classified:

| Status | Meaning |
| --- | --- |
| **up** | Everything that ran succeeded. A 4xx response still counts: the server answered. |
| **degraded** | Reachable, but a 5xx response, a certificate that doesn't validate, or a response at or over `slowResponseMs` (default 1500 ms). Response time is the full HTTP request, or the TCP connect time when there is no HTTP check. |
| **down** | DNS, the TCP connection, the TLS handshake or the HTTP request failed. |
| **blocked** | The target resolves to a loopback, private (LAN), link-local or other reserved address and `allowPrivateTargets` is off. This is a setting, not an outage, so it never raises an alert. |

- **The target guard runs on every check**, not only when a target is saved, because what a name resolves to can change. Connections go through `safety.Guard`'s dialer, and proxy environment variables are ignored while the guard is on, so the dialer always sees the real destination. `allowPrivateTargets` is off by default; turn it on to monitor your router, NAS or a service on `localhost`.
- **Scheduling.** First checks after start-up are staggered 2 s apart, at most 4 checks run at once, and one check is capped at 25 s.
- **History.** Every check is written to the `net_checks` table with its status, DNS / connect / TLS / time-to-first-byte / response times, HTTP status and certificate days left. The last 60 checks per target are also kept in memory.
- Changing a target's address starts its history view over; renaming it keeps it.

## Security analysis

Every scan you run from the Network page also runs a security analysis. It is built to be specific about what it knows: an open port, a version string and a confirmed vulnerability are different things, and Net-Pulse labels each finding with how strong its evidence is.

| Tier | What it means | Example |
| --- | --- | --- |
| **Exposure** | A risky service is reachable. Not a vulnerability by itself. | RDP (3389), SMB (445), MySQL (3306), an unauthenticated Docker API (2375) |
| **Configuration** | Measured directly by the scan. | Certificate invalid, expired or expiring in ≤ 14 days; site served over plain HTTP; server discloses its exact version |
| **Version match** | The version the service announces is inside a CVE's affected range. The host *may* be affected: Linux distributions often backport fixes without changing the version string, so confirm the installed patch level. | `OpenSSH 8.2p1` matching CVEs listed for OpenSSH before 9.3 |
| **Known exploited** | A version match on a CVE that CISA lists as exploited in the wild. Raised to at least high severity, with CISA's required action and any ransomware use. | A match on a KEV entry |

**How it works.**

1. The scan's open ports are connected to again and whatever the service sends first is read (up to 1 KB, 4 ports at a time, through the same target guard as every probe). HTTP headers come from the HTTP check.
2. Banners are matched against product patterns (OpenSSH, Dropbear, vsftpd, ProFTPD, Exim, Postfix, nginx, Apache, IIS, PHP, MySQL, MariaDB and more) to get a product, a version and its CPE name. Control characters are stripped and evidence is capped at 160 characters.
3. For each identified product with a version, the CVEs NVD lists for that CPE are looked up (cached for 24 hours) and matched against the version **locally**, using NVD's version ranges.
4. Matches are cross-checked against the KEV catalog. Up to 8 CVEs per finding are shown, known exploited first, then by CVSS score.

A service that hides its version is noted as "could not be checked", which is good practice rather than a problem. If a product's CVEs haven't been fetched yet, the scan returns right away and the Security section updates itself when the lookup finishes.

**Vulnerability intelligence (opt-in).** Turn it on in **Settings → Vulnerability intelligence**. Net-Pulse then keeps a local copy of three public sources and refreshes each every `refreshHours` (default 24):

| Source | Used for |
| --- | --- |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | known-exploited findings, KEV browser and trends |
| [NIST NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVEs published in the last `cveDays` (default 30) for browsing and trends; per-product lookups for version matching |
| [CISA cybersecurity advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | advisory list |

The first NVD download takes about a minute. Without an API key the NVD allows 5 requests per 30 seconds, so Net-Pulse spaces requests 6 s apart. A free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) raises that limit; set it in the environment and requests go out 1 s apart:

```powershell
setx NVD_API_KEY "your-key"
```

Like the Anthropic key, it is read from the environment only, never stored, logged or sent to the browser. A failed refresh keeps the previous data and is retried after 15 minutes.

**Scan history and compare.** Each dashboard scan is saved with its raw results. Opening a saved scan re-runs the analysis against the current CVE data, so a CVE published after the scan still shows up. On the **Security** page, tick two scans and press **Compare** to see ports opened or closed, version changes, and new, resolved or changed findings.

**Report.** **Report** on a scan opens a standalone HTML page: severity summary, what each tier means, changes since the previous scan of the same host, every finding with its CVE table, identified services, scan details, a device summary and references. It contains no scripts and is served with `Content-Security-Policy: default-src 'none'`, because it shows text that came from the scanned server. **Ctrl+P → Save as PDF** exports it; **Download** saves the HTML.

**What it doesn't do.** It doesn't exploit, log in to or fuzz anything, and it never claims a host is compromised. It sees only what a service announces from where the scan runs: filtered ports, services behind authentication and backported patches are invisible to it.

## Architecture

```
 ┌────────────────────────────── netpulse (one Go binary) ───────────────────────────────┐
 │                                                                                       │
 │   netpulse serve                                    netpulse scan <target>            │
 │   ──────────────                                    ──────────────────────            │
 │   collector/  cpu · mem · gpu · disk · net · procs  cli/     flags, text / JSON       │
 │       │  one Snapshot every 2 s                        │                              │
 │       ▼                                                ▼                              │
 │   monitor/    loop · 30-min ring · 10 s buckets     engine/  target parsing, one      │
 │       │                    │                           │     Report per scan          │
 │       ▼                    ▼                           ▼                              │
 │   analyzer/   health ·   storage/  SQLite           probe/   dns · ports · tcp ·      │
 │   alerts · analysis      history + alerts              │     tls · http               │
 │       │                                                ▼                              │
 │       ▼                                             result/  pure data, JSON ready    │
 │   api/  JSON on 127.0.0.1:8787 + embedded web/dist                                    │
 │       │                                             safety/  guard for targets the    │
 │       └─▶ ai/  optional Anthropic API (Ask Pulse)            caller doesn't own       │
 └───────┼───────────────────────────────────────────────────────────────────────────────┘
         ▼
   React + TypeScript dashboard (polls the API; pauses while the tab is hidden)
```

```
cmd/netpulse/          single binary: `scan` and `serve` subcommands
internal/
  agent/               `serve`: flags, wiring, graceful shutdown
  collector/           telemetry sources; *_windows.go holds PDH, DXGI and drive-type code
  analyzer/            health scoring, alert state machine, series summaries, performance analysis
  ai/                  optional Anthropic API client for Ask Pulse, isolated from monitoring
  monitor/             collection loop, live ring buffer, downsampling, self-measurement
  storage/             SQLite schema, queries, retention pruning
  api/                 HTTP handlers and response types (dto.go)
  models/              telemetry types shared across layers
  config/              config file load/validate/save
  cli/                 `scan`: flags and text rendering
  engine/              target parsing and orchestration into one Report
  probe/               dns, tcp, port scan, tls, http probes + error classification
  result/              structured diagnostic result types (pure data, JSON ready)
  safety/              target checks for callers that don't own the target
  netwatch/            scheduled checks of network targets, on-demand scans and banner grabs
  fingerprint/         software and version identification from banners and HTTP headers
  intel/               NVD, CISA KEV and advisories client, sync service, CVE version matching
  security/            tiered security findings for a scan, scan-to-scan diff
  report/              standalone HTML security report
deploy/
  demo-config.json     the public demo's settings and targets
Dockerfile, render.yaml  container image and Render blueprint for the demo
web/
  src/components/      charts (hand-written SVG), tiles, panels, status pills
  src/pages/           Dashboard, Performance, Network, Security, Analysis, Processes, Alerts, Settings
  src/hooks/           polling, hash routing, theme
  src/services/        typed API client
  src/types/           API response types
  src/lib/             formatting, sorting/filtering, chart math (unit-tested)
  embed.go             embeds web/dist into the Go binary
```

The full picture, with data-flow diagrams for telemetry, monitoring, scans, intelligence and Ask Pulse, is in [ARCHITECTURE.md](ARCHITECTURE.md).

Design notes:

- **Collectors are isolated.** Each runs inside a guard that turns errors *and panics* into a per-component status, so a failing driver or missing sensor produces an "unavailable" field instead of a crash.
- **Unavailable is not zero.** Metrics that can't be read are `null` in JSON and show as "Unavailable" in the UI, often with a tooltip explaining why.
- **The diagnostics engine never prints.** It returns `result.Report` values; `cli` renders them and the agent serves them as JSON. Dependency direction is one-way: `cli -> engine -> probe -> result`.
- **The API layer owns its response types** (`internal/api/dto.go`). Handlers depend on a small `Source` interface, which keeps them testable without real hardware.
- **No global mutable state:** rate baselines live on collector structs, shared state lives on the monitor behind a mutex, and configuration sits in a concurrency-safe store.

## Technology stack

| Layer | Choice | Why |
| --- | --- | --- |
| Agent and CLI | Go 1.24, standard library `net/http`, `log/slog`, `embed` | Small static binary, low overhead |
| Network diagnostics | Standard library only (`net`, `crypto/tls`, `net/http/httptrace`) | Real handshakes and timings with no third-party networking code |
| AI (optional) | Anthropic Messages API over plain `net/http` | No SDK dependency; isolated in `internal/ai` |
| System metrics | [gopsutil v4](https://github.com/shirou/gopsutil) | Mature, cross-platform CPU/memory/disk/network/process access |
| Windows specifics | `golang.org/x/sys/windows` calling PDH (`pdh.dll`) and DXGI (`dxgi.dll`) directly | Vendor-neutral GPU data without cgo or vendor SDKs |
| Storage | SQLite via [ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3) | Pure Go (WebAssembly build of SQLite), so no C compiler or DLL is needed on Windows |
| Frontend | React 19, TypeScript, Vite | No UI framework and no chart library: charts are ~200 lines of SVG |
| Tests | Go `testing` + `httptest`; Vitest for frontend logic | |

The frontend has two runtime dependencies (`react`, `react-dom`). The Go module has three direct dependencies, all used by the agent; the diagnostics engine uses only the standard library.

## How telemetry is collected

| Metric | Windows source | Notes / fallback |
| --- | --- | --- |
| CPU utilization (total, per core) | System CPU time counters (gopsutil → `GetSystemTimes` / `NtQuerySystemInformation`), differenced between samples | Computed by Net-Pulse from raw counters, not a library helper with hidden global state |
| CPU model, cores, threads, base clock | gopsutil `cpu.Info` / `cpu.Counts` | |
| CPU current clock | PDH `\Processor Information(_Total)\% Processor Performance` × base clock | Same method Task Manager uses. On Linux: `scaling_cur_freq` from sysfs |
| CPU temperature | WMI `MSAcpi_ThermalZoneTemperature` (via gopsutil) | Often needs admin rights and is often a motherboard zone rather than the CPU die, so the UI labels the source. Unavailable is common on Windows. Polled every 10 s, with a 5-minute back-off after failures |
| Memory | `GlobalMemoryStatusEx` (gopsutil) | "Used" = total − available, matching Task Manager's "In use" |
| GPU adapters | DXGI `IDXGIFactory1::EnumAdapters1` → name, vendor ID, dedicated VRAM, LUID | Software and remote adapters are skipped |
| GPU utilization, engines | PDH `\GPU Engine(*)\Utilization Percentage` (Windows 10 1709+, WDDM 2.x) | Summed per physical engine across processes. Adapter utilization = busiest engine, as in Task Manager |
| GPU memory used | PDH `\GPU Adapter Memory(*)\Dedicated Usage` | Joined to DXGI adapters by LUID |
| GPU temperature | `nvidia-smi` if installed (polled every 10 s) | No vendor-neutral Windows API exists, so AMD and Intel show "Unavailable" |
| Disks | Volume enumeration + `GetDiskFreeSpaceEx`; I/O from `IOCTL_DISK_PERFORMANCE` (gopsutil) | Only fixed and removable drives. Network shares and optical drives are skipped because querying them can block. Read-only volumes are ignored |
| Network | Interface byte counters (gopsutil) | Loopback excluded. Per-interface deltas, so an adapter reset only zeroes its own rate |
| Processes | Toolhelp snapshot + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` per process (gopsutil) | CPU % = CPU-time delta ÷ (elapsed × logical cores). Collected **only while the Processes page is open**, cached for 1.5 s. Windows provides no per-process status through this API, so status shows "—" there |
| Uptime, host | gopsutil `host` | |

Non-Windows platforms (used for development and CI) share everything except the Windows GPU path; there, GPU data comes only from `nvidia-smi` if it is present.

## How health scoring works

Each category gets a score from 0 to 100 from a simple piecewise-linear rule: full marks up to a "good" level, then a linear fall to a floor at a "bad" level. The rules live in `internal/analyzer/health.go`, are covered by tests, and are also explained in the Settings page.

| Category | Input | Full score at | Floor at | Floor score | Weight |
| --- | --- | --- | --- | --- | --- |
| CPU | 5-minute average utilization | ≤ 50 % | ≥ 95 % | 40 | 25 % |
| Memory | Current % used | ≤ 70 % | ≥ 95 % | 35 | 25 % |
| Disk | Lowest free space across drives | ≥ 20 % free | ≤ 5 % free | 25 | 20 % |
| Temperature | Hottest of CPU / GPU | ≤ 70 °C | ≥ 95 °C | 25 | 20 % |
| GPU | 5-minute average utilization | ≤ 70 % | ≥ 98 % | 60 | 10 % |

- **Overall** is the weighted average of the categories that have data, renormalised over their weights, and then **capped at the worst category + 25**, so one critical problem (such as an almost-full system drive) can't be averaged away by four healthy categories.
- Categories without data (no GPU counters, no temperature sensor) are **excluded**, not guessed.
- Grades: ≥ 85 Good · ≥ 65 Fair · ≥ 40 Poor · otherwise Critical.
- The score always comes with a one-line explanation naming the main factor, e.g. *"CPU is the main factor: 5-minute average utilization 97% (full score at ≤50%)."*

These are rules of thumb for a typical desktop. The score is a quick summary of *load and headroom right now*, **not** a precise or scientific measure of hardware health, and it says nothing about component wear or failure risk.

## Performance analysis

`internal/analyzer/performance.go` runs on request (`GET /api/analysis`, and before every Ask Pulse question). It uses data Net-Pulse already has: the in-memory history for the last 5 minutes, the latest snapshot, the process list, and the latest state of every monitored network target (`internal/analyzer/network.go`). There is no machine learning or statistical modelling, only the thresholds below.

| Finding | Rule (defaults) | Severity |
| --- | --- | --- |
| Sustained high CPU usage | 5-minute CPU average ≥ 85 % / ≥ 95 % | warning / critical |
| High memory usage | 5-minute memory average ≥ 85 % / ≥ 95 % | warning / critical |
| Program using a lot of CPU | One program (processes with the same name combined) ≥ 25 % / ≥ 50 % of the whole machine, at the time of analysis | warning / critical |
| Program using a lot of memory | One program ≥ 20 % / ≥ 35 % of RAM | warning / critical |
| High disk activity | 5-minute read + write average ≥ 50 MB/s / ≥ 200 MB/s | info / warning |
| High GPU usage | 5-minute GPU average ≥ 85 % / ≥ 97 % (normal while gaming, so never critical) | info / warning |
| Possible CPU bottleneck | CPU average ≥ 80 %, GPU average between 15 % and 60 %, and CPU at least 25 points above GPU | warning |
| Low free space | Drive free space at or below the configured disk thresholds (10 % / 5 %) | warning / critical |
| All monitored targets unreachable | At least 2 targets checked and every one failed its last check. Points at this PC's connection (Wi-Fi or cable, router, DNS, VPN); when every name failed to resolve, at DNS specifically | critical |
| Network target unreachable | A target failed its last check while others are fine, so the problem is that service or the route to it | warning; critical from `failuresBeforeAlert` checks in a row |
| Network target slow / server errors / bad certificate | The last check was degraded: response ≥ `slowResponseMs`, an HTTP 5xx, or a certificate that doesn't validate | warning |
| TLS certificate expiring | ≤ 21 / ≤ 7 days left, or expired (the configured `certExpiry` days) | warning / critical |
| Network target had outages | Reachable now, but under 99 % of at least 10 checks in the last 24 hours succeeded | info |

- Each finding carries: **issue** (title), **severity**, **explanation**, **evidence** quoting the measured values (for example *"CPU averaged 91% over the last 5 minutes while GPU usage averaged 48%."*), and a **suggested action**. Recommendations are de-duplicated and ordered by severity.
- The overall status is the highest finding severity, `ok` when nothing is found, or `collecting` when there isn't enough history yet.
- **Nothing is guessed.** The sustained checks only run once there is at least 1 minute of history. If GPU utilization, disk counters or the process list aren't available, the related checks are skipped and a note says why.
- **Is it the PC or the network?** When every finding is a network finding, the summary says so: *"The PC itself looks fine: no CPU, memory, GPU or disk problems were found."* Network findings are built from target names and a coarse reason code (`dns`, `connect`, `tls_handshake`, `certificate`, `http`, `server_error`, `slow`), never from raw error text, so they carry no IP addresses. Blocked targets are skipped with a note, as is the whole network section when no targets are configured.
- The Windows *System Idle Process* is ignored (its "CPU use" is idle time). Programs split across many processes, like browsers, are judged as one program.
- The bottleneck rule needs some GPU activity: an idle GPU has no work to be starved of, so a CPU-only job such as compiling shows as high CPU, not as a bottleneck.
- Process CPU is a point-in-time reading (the same one the Processes page shows), so a program that is just starting up can briefly appear.

## Ask Pulse: AI assistant

Ask Pulse explains the analysis in plain language and answers follow-up questions. It is optional and isolated: the code lives in `internal/ai`, nothing in the collectors, monitor or analyzer depends on it, and it runs only when you ask a question.

**How it works.** When you ask a question, the agent runs a fresh analysis and sends the Anthropic API one request containing a system prompt, your question, up to 8 earlier turns of the conversation, and a JSON block with:

- the analysis report (findings, 5-minute averages and peaks, notes about skipped checks);
- the health score and active alerts;
- basic hardware and current usage (OS version, CPU model and cores, RAM size, GPU names and usage, drive letters, sizes and free space);
- the top 5 programs by CPU and by memory (names and usage only);
- each monitored network target's status, reason code, consecutive failures, last response time, HTTP status, certificate days left and 24-hour uptime, **by name only**. A target with no name of its own is named after its address, so it is sent as *"Monitored target N"* instead. Network alerts are sent with a rewritten reason, because their stored reason quotes the raw error and with it resolved IP addresses.
- the last three saved security scans, re-analysed with current CVE data: open ports, identified software and versions, and each finding's tier, severity, title, explanation, fix and CVEs (id, severity, CVSS, known-exploited). Scanned hosts are sent as *"Host A"*, *"Host B"*; targets, addresses, banners and URLs are not.

The system prompt tells the model to base every statement on that data, quote the actual numbers, say when something wasn't measured, only report issues that appear in the findings or alerts, tell "this PC" problems from network problems (one target down vs. all of them), and never recommend registry edits, "optimizer" tools or disabling security software. For security it spells out what each finding tier allows the model to claim: an open port is not a vulnerability, a version match means the host *may* be affected until the patch level is confirmed, it never says a host is hacked or compromised, and it never mentions a CVE that isn't in the data. Hostname, file paths, user names and monitored addresses are never sent.

**Configure the API key.** The key is read from an environment variable on the machine running the agent. It is never written to disk by Net-Pulse, never logged and never sent to the browser.

```powershell
# PowerShell, current session only
$env:ANTHROPIC_API_KEY = "sk-ant-..."
.\bin\netpulse.exe serve

# Or persist it for your user account (open a new terminal afterwards)
setx ANTHROPIC_API_KEY "sk-ant-..."
```

Optional variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | *(unset: assistant off)* | Enables Ask Pulse |
| `NETPULSE_AI_MODEL` | `claude-sonnet-5` | Model to use, e.g. `claude-haiku-4-5` for lower cost |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | Send requests through an API gateway or proxy instead |

At startup the log says either `Ask Pulse enabled model=...` or `Ask Pulse disabled`.

**Use it.** Open **Analysis** in the dashboard, then click a suggested question or type your own (Enter sends, Shift+Enter adds a new line). Without a key, the chat area explains how to enable it and the rest of the page works as normal.

**Without AI.** Monitoring, health scoring, alerts, history and the full performance analysis are all local and work the same with or without an API key. Only the chat box needs it.

Each question is a paid API call on your Anthropic account. Answers typically take a few seconds.

## Alerts

| Rule | Condition (defaults) | Severity |
| --- | --- | --- |
| High CPU usage | ≥ 90 % for 60 s / ≥ 97 % for 60 s | warning / critical |
| High memory usage | ≥ 85 % for 30 s / ≥ 95 % for 30 s | warning / critical |
| Low disk space (per drive) | ≤ 10 % free / ≤ 5 % free | warning / critical |
| High CPU temperature | ≥ 85 °C for 30 s / ≥ 95 °C for 30 s | warning / critical |
| High GPU temperature (per adapter) | ≥ 83 °C for 30 s / ≥ 90 °C for 30 s | warning / critical |
| Sustained CPU load | 15-minute average ≥ 75 % | info |
| Network target unreachable (per target) | down on `failuresBeforeAlert` (default 3) checks in a row | critical |
| Network target slow (per target) | response ≥ `slowResponseMs` on `failuresBeforeAlert` checks in a row | warning |
| TLS certificate expiring (per target) | ≤ 21 days / ≤ 7 days left, or expired | warning / critical |

The engine (`internal/analyzer/alerts.go`) is a small deterministic state machine designed to avoid alert spam:

- **Sustain.** The threshold must be breached on every sample for the whole sustain period. A single dip below resets the timer.
- **Escalation.** A warning that later sustains past the critical line is upgraded in place (same alert ID) rather than duplicated.
- **Hysteresis.** An alert resolves only once the value is clearly back to normal (10 points below the warning line for CPU, 5 for memory and temperatures, 1 for disk free space), so values hovering at the line don't flap.
- **Cooldown.** After resolving, the same rule stays silent for `alertCooldownSeconds` (default 300).
- **Vanished targets.** If a drive is unplugged or a sensor disappears, its open alert is resolved with a note instead of being left dangling.
- **Restarts.** Alerts left open when the agent stopped are closed at the next start ("closed at restart"), because their state can't be known.
- The sustained-load rule only evaluates once 90 % of its window has been observed.

Network rules count consecutive checks instead of using sustain times, because a target produces one value per check interval. The unreachable and slow alerts resolve on the first good check. The certificate alert keeps its last known expiry through a failed check, so a short outage doesn't close and re-open it. A target that is removed has its alerts resolved.

Every alert records rule, component, target, severity, title, human-readable reason, value, threshold, start, last update and resolution time.

## History and retention

- Samples are collected every `sampleIntervalSeconds` (default 2 s) and kept at full resolution in memory for 30 minutes, which serves the 5m / 15m / 30m ranges and the rolling windows used for scoring.
- Every `historyIntervalSeconds` (default 10 s) the buffered samples are **averaged into one SQLite row**. Peak CPU and GPU within the bucket are kept in separate columns, so short spikes still show as peaks. That is about 8,640 rows per day.
- Drive fill level is written once per minute per drive.
- Network checks are written one row per check per target.
- Dashboard scans are written one row per scan (summary columns plus the raw report and identified services as JSON) and pruned with the rest after `retentionDays`.
- Vulnerability intelligence is replaced on each refresh. CVEs older than `cveDays` are pruned unless a product lookup still uses them.
- Ranges of 1h and longer are read from SQLite and bucketed server-side to about 300 points.
- **Retention:** every hour, samples, drive rows, network checks and *resolved* alerts older than `retentionDays` (default 7, max 90) are deleted.
- **What is stored:** numeric metrics, drive mount points, alert records, for each network check its target id, status, timings, HTTP status, certificate days left and a one-line error, and for each saved scan its target and full report, including service banners. Process names, paths and command lines are **never** written to disk. Hostname is only shown live.
- Location: `%APPDATA%\NetPulse\history.db` (override with `-data-dir`).

## API overview

All endpoints are `GET` unless noted, return JSON, and are served only on the loopback interface. Unavailable metrics are `null`. Errors look like `{"error": "..."}`.

| Endpoint | Returns |
| --- | --- |
| `/api/system` | Everything the dashboard needs: host info, uptime, health report, CPU, memory, GPU, disks, disk I/O, network, active alerts, per-collector status, agent footprint |
| `/api/health` | Health report only |
| `/api/cpu?range=15m` | Current CPU stats + average/peak for the range |
| `/api/memory?range=15m` | Current memory stats + average/peak |
| `/api/gpu?range=15m` | GPU report (adapters, engines, availability reason) + average/peak |
| `/api/disks` | Drives with capacity, free %, space status and I/O rates |
| `/api/network?range=15m` | Current rates and totals + download/upload average/peak |
| `/api/processes` | Process list (read-only) |
| `/api/metrics?range=1h[&disks=1]` | Time series + per-metric summary; optional drive fill history |
| `/api/alerts?limit=200` | Active alerts (from memory) + stored history |
| `/api/settings` | Current configuration |
| `PUT /api/settings` | Update configuration (partial JSON is merged; validated; persisted) |
| `/api/analysis` | Performance analysis (status, summary, findings, recommendations, notes, 5-minute metrics) and whether Ask Pulse is enabled |
| `POST /api/ai/ask` | `{"question": "...", "history": [{"role": "user"\|"assistant", "content": "..."}]}` → `{"answer", "model", "generatedAt", "analysis"}`. Returns `503` when no API key is configured, `502`/`504` for upstream errors or timeouts |
| `/api/targets` | Monitored targets: live status, last check with timings, recent checks, consecutive failures, next check time and 24-hour uptime |
| `POST /api/targets` | Add a target: `{"name": "...", "target": "..."}` → `201` with the new target. The id is derived from the name. `422` with `"blocked": true` if the guard would refuse it |
| `DELETE /api/targets/{id}` | Remove a target (`204`); its alerts resolve |
| `/api/targets/{id}/history?range=24h` | Bucketed checks (up / degraded / down counts, average and peak response time) and uptime for the range |
| `POST /api/targets/{id}/check` | Run the next check now (`202`) |
| `POST /api/scan` | On-demand diagnostics: `{"target": "...", "checks": ["dns","ports","tcp","tls","http"], "ports": "22,80,443"}` → `{"report": ...}`, the same report as `netpulse scan -json`. Checks default to all and ports to the CLI's default list, at most 1024 ports. One scan at a time (`429` while busy); `422` with `"blocked": true` for refused targets |

Security endpoints:

| Endpoint | Returns |
| --- | --- |
| `POST /api/scan` | Now also returns `{"id", "saved", "security"}`: the saved scan's id and its security report (findings, identified services, notes, pending CVE lookups, counts by severity and tier) |
| `/api/scans?limit=50` | Saved scans, newest first: time, target, open ports, finding count and worst severity |
| `/api/scans/{id}` | One saved scan, re-analysed with current intel (`{"id", "saved", "report", "security"}`) |
| `DELETE /api/scans/{id}` | Delete a saved scan (`204`) |
| `/api/scans/compare?from=ID&to=ID` | Diff of two scans: opened/closed ports, service changes, new/resolved/changed findings, other changes, summary |
| `/api/scans/{id}/report[?download=1]` | Standalone HTML report (`download=1` sends it as an attachment) |
| `/api/intel/status` | Whether intelligence is on, per-source last sync / error / item count, pending product lookups |
| `/api/intel/summary` | Status plus trends: CVEs by week, severity and CWE, KEV additions, vendors and ransomware counts |
| `/api/intel/cves?severity=critical,high&q=&cwe=&kev=1&days=30&limit=50&offset=0` | Recent CVEs from the local copy |
| `/api/intel/kev?q=&ransomware=1&days=90` | Known exploited vulnerabilities, newest first |
| `/api/intel/advisories` | CISA advisories |
| `POST /api/intel/sync` | Refresh all feeds now (`202`; `409` when intelligence is off) |

Intel endpoints return `503` when the history database is unavailable. In demo mode, scans are scoped to each visitor by an `HttpOnly` cookie and `POST /api/intel/sync` is read-only (`403`).

Ranges: `5m`, `15m`, `30m`, `1h`, `6h`, `24h`, `7d`. Before the first sample completes, telemetry endpoints return `503`. If the history database is unavailable, long ranges return `503` while live endpoints keep working.

```jsonc
// GET /api/cpu?range=5m (real response from the Linux dev VM, numbers rounded)
{
  "timestamp": "2026-09-24T17:23:10.085-04:00",
  "current": {
    "model": "Intel(R) Xeon(R) Processor @ 2.80GHz",
    "physicalCores": 2,
    "logicalCores": 2,
    "baseFrequencyMHz": 2800.258,
    "currentFrequencyMHz": null,   // not exposed by this VM -> null, never 0
    "usagePercent": 0.25,
    "perCorePercent": [0.99, 0],
    "temperatureC": null
  },
  "range": "5m",
  "summary": { "available": true, "avg": 0.69, "peak": 1.5, "current": 0.25 }
}
```

Security hardening, since any web page can try to reach `localhost`:

- The agent binds to `127.0.0.1` by default.
- Requests whose `Host` header isn't a loopback name are rejected, which blocks DNS-rebinding pages.
- CORS is not enabled.
- Every `POST` and `PUT` endpoint requires `Content-Type: application/json`, which a cross-site form can't send.
- Scans and monitored targets go through Net-Pulse's target guard, so a page or person using the API can't reach loopback, the LAN or cloud metadata addresses unless `allowPrivateTargets` is on.
- The Anthropic and NVD API keys stay in the agent's environment. No endpoint returns them.
- The security report is served with `default-src 'none'` and renders scanned-server text through `html/template` escaping.
- Responses carry a strict CSP and `nosniff`.

## Configuration

Settings live in `%APPDATA%\NetPulse\config.json`. The file is optional: missing fields keep their defaults, an invalid file is reported and defaults are used instead. See [`config.example.json`](config.example.json) (a test keeps it identical to the built-in defaults).

| Key | Default | Range | Notes |
| --- | --- | --- | --- |
| `listenAddress` | `127.0.0.1` | | Restart required |
| `port` | `8787` | 1–65535 | Restart required; `-port` flag overrides |
| `sampleIntervalSeconds` | `2` | 1–60 | Applied live |
| `historyIntervalSeconds` | `10` | sample interval–600 | Averaging bucket for SQLite |
| `retentionDays` | `7` | 1–90 | |
| `alertCooldownSeconds` | `300` | 0–3600 | |
| `thresholds.*` | see [Alerts](#alerts) | | `warning`, `critical`, `sustainSeconds`; `sustainedCpu` has `averagePercent`, `windowMinutes` (≤ 25) |
| `network.allowPrivateTargets` | `false` | | Allow loopback, LAN and other reserved addresses |
| `network.checkIntervalSeconds` | `60` | 15–3600 | |
| `network.failuresBeforeAlert` | `3` | 1–10 | Also used for the slow-response alert |
| `network.slowResponseMs` | `1500` | 50–60000 | |
| `network.certExpiry` | `21` / `7` days | 1–365 | `warningDays` ≥ `criticalDays` |
| `network.targets` | `[]` | up to 25 | `id` (lowercase letters, digits, dashes), `name`, `target` (anything `netpulse scan` accepts) |
| `intel.enabled` | `false` | | Download vulnerability intelligence (always on in the demo) |
| `intel.cveDays` | `30` | 7–120 | Window of recent CVEs kept for browsing and trends |
| `intel.refreshHours` | `24` | 6–168 | How often each feed is refreshed |

Command-line flags:

```
netpulse.exe serve [-data-dir DIR] [-config FILE] [-port N] [-open=false]
```

`-open` (default on Windows) opens the dashboard in your browser at startup.

## Setup

**Requirements:** Windows 10 1709+ or Windows 11 (x64) for the full agent (the `scan` command and development builds also run on Linux and macOS), [Go 1.24+](https://go.dev/dl/), [Node.js 20.19+ or 22.12+](https://nodejs.org/) (for building the frontend).

```powershell
git clone https://github.com/dirirahmed/Net-Pulse.git
cd Net-Pulse

# 1. Build the dashboard (output goes to web/dist, which the Go binary embeds)
cd web
npm install
npm run build
cd ..

# 2. Build the binary
go build -trimpath -ldflags "-s -w" -o bin\netpulse.exe .\cmd\netpulse

# 3. Run it (opens http://127.0.0.1:8787)
.\bin\netpulse.exe serve
```

Upgrading from PC Sentinel: if `%APPDATA%\PCSentinel` exists and `%APPDATA%\NetPulse` doesn't, the agent keeps using the old folder, so settings and history carry over. `PCSENTINEL_AI_MODEL` is still read if `NETPULSE_AI_MODEL` isn't set.

Stop with `Ctrl+C`. Buffered history is flushed and the database closed on shutdown. Running as Administrator is optional: it can make CPU temperature and a few protected process paths readable, but everything else works without it.

You can also cross-compile the Windows binary from Linux or macOS: `make windows`. A `Makefile` wraps the common commands for systems with `make`.

## Development

Run the agent and the Vite dev server side by side. Vite proxies `/api` to the agent and gives hot reload:

```powershell
go run ./cmd/netpulse serve -open=false    # terminal 1: API on :8787
cd web; npm run dev                     # terminal 2: UI on http://localhost:5173
```

If you build the Go binary without building `web/` first, it runs in API-only mode and logs a warning.

Releases are built by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a version tag is pushed. It runs the frontend and Go tests, builds the binaries with the version stamped in, smoke-tests the Linux build and publishes a GitHub Release with the archives and checksums:

```bash
git tag v3.0.0
git push origin v3.0.0
```

Formatting and checks:

```
gofmt -l .            # must print nothing
go vet ./...
cd web && npm run typecheck && npm run format
```

## Testing

```
go test ./...
go test -race ./...
go vet ./...
go test -bench=. ./internal/probe
cd web && npm test
```

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the frontend build and tests, `go vet`, and `go test` on both `windows-latest` and `ubuntu-latest` (plus `gofmt` and `-race` on Linux), so the real collectors are exercised on a Windows host on every push.

What the tests cover:

- **probe / engine / safety / cli:** DNS with a fake resolver, port parsing and the worker-pool scanner (loopback listeners), TCP error classification, verifying TLS against `httptest` certificates (expired, wrong host, self-signed), HTTP redirects and timings, target parsing, that `Options.Dialer` is used by every probe, the reserved-address and hostname blocklists including IPv4-mapped IPv6, and CLI flag handling. These need no internet access.
- **cmd/netpulse and agent:** subcommand dispatch, help, `version`, unknown commands, the legacy data-directory fallback, `$PORT` handling, and that the shipped demo config loads, validates and gets the demo overrides.
- **api, demo mode:** settings and targets read-only with `403`, check-now still allowed, Ask Pulse off even with a key, any host name accepted (and still rejected outside demo mode), the 64-port cap, the shared scan rate limit and its refill, a demo-specific blocked-target message, and `/healthz` answering before the first sample.
- **netwatch:** check classification for every outcome (DNS, TCP, TLS handshake and certificate failures, 5xx vs 4xx, slow responses, IP literals), scheduling on the interval and "check now", the unreachable alert opening only after N consecutive failures and resolving on recovery, the slow alert, certificate expiry escalating warning → critical under the same ID and surviving an outage, removed and re-pointed targets, and, with real sockets, a loopback HTTP server checked as up and the guard blocking it by default.
- **network storage:** check bucketing and uptime counts with blocked checks excluded, pruning, and upgrading a version 1 database in place.
- **analyzer:** scoring-rule boundaries, the worst-category cap, exclusion of unavailable categories, grade cut-offs, the alert sustain timer (including reset on a dip), escalation keeping the same ID, the hysteresis band, cooldown, resolution of vanished targets, rules skipped when sensors are missing, disk-space classification, and series summaries using peak columns.
- **collector:** counter-rate and counter-reset handling, CPU busy-time math, memory underflow protection, the Task-Manager-equivalent GPU engine aggregation (per-engine summing, clamping, multi-adapter), LUID formatting matching PDH names, `nvidia-smi` parsing including `[N/A]`, CPU sensor selection and ACPI labelling, sensor back-off, per-interface network deltas with adapter resets, partition filtering (bind mounts, read-only images), process CPU % with PID reuse, panic recovery, and **real collection on the host running the tests**.
- **storage** (temp databases): round-trip and bucketed averaging, peak preservation, retention pruning (keeping open alerts), alert upsert, restart cleanup, a corrupt database file, and a newer-schema guard.
- **monitor:** snapshot publication, alert persistence, downsampling arithmetic, continued monitoring during storage failures and recovery, live-only operation without a database, ring-buffer trimming, and window-coverage rules.
- **api** (`httptest`): 503 before the first sample, JSON shape and `null` for unavailable data, range summaries, graceful degradation when history fails, bad ranges and limits, settings validation and partial updates, restart-required reporting, rejection of foreign `Host` headers, the SPA fallback and asset caching.
- **config:** defaults, partial files, invalid values, threshold ordering, atomic persistence, and example-file parity.
- **analysis:** CPU and memory detection at each severity boundary, the 1-minute coverage rule, per-program CPU and memory detection with same-name grouping and the idle process excluded, the CPU/GPU bottleneck rule and its exclusions (busy, idle or unmeasured GPU), disk activity and free space, severity ordering and recommendation de-duplication. Network: healthy targets, one target down (blaming the service, warning before `failuresBeforeAlert`), every target down (blaming the connection, DNS when every name failed), slow / server-error / bad-certificate targets, certificate expiry, the uptime rule's minimum check count, blocked-target notes, the "PC looks fine" summary only when there are no PC findings, and that no raw error text reaches a finding.
- **ai** (fake Anthropic server via `httptest`): disabled without a key, environment configuration, request headers and body (system prompt, conversation, findings in the data block), answer parsing, error mapping (401, 429, 529, non-JSON), truncated and empty answers, timeouts, and that the key never appears in errors.
- **api, analysis with network targets:** network findings on `/api/analysis` (with certificate days kept from an earlier check), the empty-targets note, and Ask Pulse privacy: an internal hostname, an IP from a raw error, `dial tcp` text and an unnamed target's domain never reach the model, user-chosen names do, unnamed targets become *"Monitored target N"*, and network alerts are rewritten.
- **api, network endpoints:** target list with uptime and without history, adding (id derivation and de-duplication, validation, the target limit, guard refusals with `"blocked": true`, content-type enforcement), deleting, history ranges and errors, check-now, scan request parsing and defaults, the 1024-port cap, busy and blocked scans, network alerts merged into `/api/system` and `/api/alerts` most severe first, and settings changes reaching the network monitor.
- **api, analysis endpoints:** `/api/analysis` built from series data, graceful degradation without history or processes, AI status reporting, `/api/ai/ask` disabled / success / validation / history sanitising / upstream errors, and that the hostname never reaches the model.
- **fingerprint:** banner parsing for each supported product (including Ubuntu-style suffixes and MariaDB behind the MySQL handshake), HTTP header parsing, control-character stripping and length caps, and real-socket grabs of service greetings over loopback.
- **intel:** version comparison (numeric and alphabetic tokens, `8.2` vs `8.2p1`), the CPE range rules (start/end, inclusive/exclusive, unbounded never matches), NVD, KEV and RSS parsing from upstream-format fixtures (rejected CVEs dropped, CVSS v4 > v3.1 > v3.0 > v2), the client's paging, 6 s request spacing, API-key header, 120-day windows and rate-limit handling against an `httptest` NVD, sync scheduling, the 15-minute retry back-off, keeping the last success on failure, the lookup queue's de-duplication and 24-hour cache, and the trend summary.
- **security:** each exposure rule's "not a vulnerability" wording, TLS and HTTP configuration findings, no CVE finding without a version, KEV escalation to at least high with CISA's action, findings sorted most severe first, notes for hidden versions, pending lookups and intel off vs unavailable, and the scan diff (ports only compared where both scans looked).
- **storage, security tables:** saving, listing and deleting scans scoped by owner, CVE search by severity, CWE and KEV with `LIKE` escaping, and pruning that keeps CVEs a product lookup still references.
- **report:** escaping of hostile banner text (`<script>` stays text), optional sections, and safe file names.
- **api, security endpoints:** scans saved with findings, re-analysis when new intel arrives, compare, the report with its CSP and download header, per-visitor scan history in demo mode and none locally, the intel endpoints and their filters, demo sync refused, settings changes waking the intel service, and scans when history is unavailable.
- **api, Ask Pulse security context:** the last scans reach the model newest first as "Host A" with tiers and CVEs, while targets and raw banners never do; and the system prompt keeps its anti-overclaiming security rules.
- **frontend** (Vitest): formatting (including `null` → "Unavailable"), process filtering and sorting (unmeasured CPU always last), chart math (nice axis maxima in decimal and binary units, gaps in lines, nearest-point hover), status-tone mapping and hash routing; analysis status tones, metric rows (unavailable stays "Unavailable"), question validation and chat-history building; network status and uptime tones (uptime never rounds up to 100%), millisecond formatting, certificate thresholds, response sparklines with gaps for failed checks, per-bucket availability, target input validation, open-ports-first sorting and the scan verdict; severity tones, tier grouping and ordering, feed status labels, bar widths and the two-scan selection cap.

## Performance of the agent itself

The agent reports its own footprint (average CPU since start, resident memory, collection time) in the sidebar and in the System panel, so you can check it on your own machine.

Measured results so far come from a **Linux development VM** (2 vCPU Intel Xeon @ 2.8 GHz, 7.8 GB RAM, about 80 processes), using default settings and reading `/proc/<pid>/stat` and `VmRSS`:

| Scenario | Agent CPU (share of whole machine) | Resident memory |
| --- | --- | --- |
| Idle, no dashboard open (120 s) | ~0.04 % | 28 MB |
| Dashboard open, 2 s polling (120 s) | ~0.08 % | 30 MB |
| Processes page open, 3 s polling (60 s) | ~0.42 % | 31 MB |

A full collection pass took about 1–2 ms on that VM. Treat these figures as indicative only: **they were not measured on Windows**, where WMI temperature queries, PDH GPU counters and per-process `OpenProcess` calls have different costs. Resident memory is dominated by the embedded SQLite (WebAssembly) runtime; the Go heap stays around 3–5 MB.

Design choices that keep overhead low:

- Process enumeration runs only while the Processes page is open.
- Temperature and `nvidia-smi` are polled every 10 s rather than every sample.
- History is downsampled before it is written.
- The UI stops polling when its tab is hidden.

## Reliability behaviour

| Situation | Behaviour |
| --- | --- |
| Sensor missing or access denied | Field is `null` and the UI shows "Unavailable"; failing sensors are retried after a 5-minute back-off |
| No GPU counters or no GPU | GPU report has `available: false` plus a reason; the GPU category is excluded from health |
| A collector errors or panics | Recovered; reported in `collectors[]` with the error; other metrics unaffected |
| Process exits during enumeration | Skipped; per-field failures (path, memory) leave that field empty |
| Recycled PID | CPU baseline keyed by PID *and* creation time, so no bogus spikes |
| Drive unplugged | Dropped from the next snapshot; its alerts resolve with "no longer reported" |
| Counter reset (adapter reconnect) | Rate reported as 0 for that interval instead of a huge value |
| Database corrupt, locked or unwritable | Agent keeps running with live data; history endpoints return 503; the error is shown in the System panel; writes resume automatically when the database recovers |
| Invalid config file | Logged; defaults used |
| Agent unreachable from UI | Banner, "Disconnected" indicator, last values kept, automatic retry |
| Second instance started | Fails fast on the port bind *before* touching the database |

## Limitations

- **Windows validation.** The Windows-specific code (PDH queries, DXGI adapter enumeration via COM vtables, drive-type filtering, PDH CPU clock) cross-compiles and passes `go vet` for `GOOS=windows`, and the parsing and aggregation logic behind it is unit-tested. However, the agent was developed and run end-to-end on Linux, so check GPU numbers against Task Manager on your hardware.
- **GPU temperature** is only available through `nvidia-smi` for NVIDIA cards. AMD and Intel GPU temperatures need vendor SDKs, which Net-Pulse doesn't use.
- **CPU temperature on Windows** is usually unavailable or approximate. The only built-in source is ACPI thermal zones, which often need admin rights and often measure the motherboard rather than the CPU die. Accurate readings need a kernel driver (as used by LibreHardwareMonitor); Net-Pulse deliberately avoids shipping one.
- **No SSD/HDD health (SMART).** Only capacity and throughput are reported.
- **Process status** isn't exposed by the Windows API used, so it shows "—" there. Protected processes may show no path or CPU value without elevation.
- **No process termination** or any other system modification, by design.
- **Analysis thresholds are fixed** rules of thumb and are not yet configurable in Settings. Process CPU findings are point-in-time readings.
- **Ask Pulse** depends on an external service and its answers come from a language model: they are grounded in Net-Pulse's data but can still be imperfect. Treat them as explanations, not guarantees.
- **Security analysis** sees only what services announce from the scanning host. Version matches can be false positives where distributions backport fixes, and services that hide their version or sit behind a filter can't be assessed. Only the listed banner protocols and HTTP headers are fingerprinted, and only TCP is scanned.
- Per-process GPU, disk and network usage aren't shown.
- History averages hide spikes shorter than the bucket, except for CPU and GPU, which keep bucket peaks. Memory peak for long ranges is the peak of the bucket averages.
- Single user and single machine. Binding to a non-loopback address is possible, but there is no authentication, so it isn't recommended.

## Privacy

- All telemetry is collected, analysed and stored locally. There is no telemetry upload, no analytics and no update check.
- **Ask Pulse is the only feature that sends your data off the machine**, and only when an API key is set *and* you ask a question. Each question sends the data listed in [Ask Pulse](#ask-pulse-ai-assistant) to the Anthropic API. The hostname, file paths, monitored and scanned addresses and the history database are never sent. Leave `ANTHROPIC_API_KEY` unset, and vulnerability intelligence off, to keep Net-Pulse fully offline apart from the targets you check.
- The API is loopback-only by default, with host-header checks.
- Throughput monitoring reads per-interface byte counters only. It never captures or inspects packets, connections, hostnames or URLs.
- **Network targets and scans are the agent's other outbound connections**, and only to the hosts you add or scan. Requests identify themselves with the `net-pulse/2.0` user agent.
- **Vulnerability intelligence** is off until you turn it on. It then downloads public feeds from `cisa.gov` and `services.nvd.nist.gov`. Product lookups send the NVD the name of detected software (for example `cpe:2.3:a:openbsd:openssh`), never the host it was found on.
- The history database holds numeric metrics, drive mount points, alert records, network check results, your saved scans (target, open ports, banners and identified software) and the downloaded public vulnerability data. Process names and paths appear live in the UI but are never persisted.
- Deleting `%APPDATA%\NetPulse` removes all stored data.
- Any off-device feature is opt-in and clearly labelled: Ask Pulse, vulnerability intelligence, and checks of the network targets you configure or scan.

## Roadmap

- Validate and tune the Windows GPU and CPU-clock paths on a range of NVIDIA, AMD and Intel systems.
- Optional LibreHardwareMonitor integration for accurate CPU and GPU temperatures when the user has it installed.
- Per-process GPU, disk and network usage (via PDH `GPU Engine` pid instances and ETW).
- Export history to CSV and a "compare two time ranges" view.
- Run as a background service or tray app with Windows toast notifications for critical alerts.
- An installer (MSIX or WinGet manifest).
- Make the analysis thresholds configurable in Settings.

## Project history

Net-Pulse started as a concurrent port scanner (V1) and became a reusable network diagnostics engine with a CLI (V2). PC Sentinel was a separate local Windows health monitor with a dashboard, performance analysis and an AI assistant. In November 2026 PC Sentinel was merged into this repository **with its full commit history** (`git log --graph` shows both lines joining) and the two were unified into one product and one binary.
