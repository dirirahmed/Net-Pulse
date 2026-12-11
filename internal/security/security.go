// Package security turns a diagnostics report and the services identified in
// it into security findings, and compares two scans.
//
// Findings come in four tiers, so an open port is never mistaken for a
// vulnerability:
//
//   - exposure: a service that is risky to leave reachable (RDP, SMB, a
//     database...). Not a vulnerability by itself.
//   - configuration: something measured directly, such as a certificate that
//     does not validate or a site served over plain HTTP.
//   - version_match: the version a service announces falls inside the
//     affected range of published CVEs. Evidence, not proof: distributions
//     often backport fixes without changing the version string.
//   - known_exploited: a version match where at least one CVE is in CISA's
//     Known Exploited Vulnerabilities catalog.
//
// Nothing here claims a device is compromised, and no finding is raised from
// a guessed version.
package security

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/intel"
	"github.com/dirirahmed/Net-Pulse/internal/result"
)

type Tier string

const (
	TierExposure       Tier = "exposure"
	TierConfiguration  Tier = "configuration"
	TierVersionMatch   Tier = "version_match"
	TierKnownExploited Tier = "known_exploited"
)

// Severities, most severe first.
var severities = []string{"critical", "high", "medium", "low", "info"}

func sevRank(s string) int {
	for i, v := range severities {
		if v == s {
			return len(severities) - i
		}
	}
	return 0
}

func tierRank(t Tier) int {
	switch t {
	case TierKnownExploited:
		return 4
	case TierVersionMatch:
		return 3
	case TierConfiguration:
		return 2
	}
	return 1
}

// CVERef is one CVE attached to a finding.
type CVERef struct {
	ID         string     `json:"id"`
	Severity   string     `json:"severity"`
	Score      *float64   `json:"score"`
	KEV        bool       `json:"kev"`
	Ransomware bool       `json:"ransomware,omitempty"`
	KEVDue     *time.Time `json:"kevDue,omitempty"`
	Summary    string     `json:"summary"`
	Published  time.Time  `json:"published"`
	URL        string     `json:"url"`
}

// Finding is one security observation with its evidence.
type Finding struct {
	ID          string   `json:"id"`
	Tier        Tier     `json:"tier"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Port        int      `json:"port,omitempty"`
	Service     string   `json:"service,omitempty"`
	Evidence    string   `json:"evidence"`
	Explanation string   `json:"explanation"`
	Remediation string   `json:"remediation"`
	CVEs        []CVERef `json:"cves,omitempty"`
	MoreCVEs    int      `json:"moreCves,omitempty"`
	References  []string `json:"references,omitempty"`
}

// Report is the security view of one scan.
type Report struct {
	Findings       []Finding             `json:"findings"`
	Services       []fingerprint.Service `json:"services"`
	Notes          []string              `json:"notes"`
	IntelEnabled   bool                  `json:"intelEnabled"`
	PendingLookups int                   `json:"pendingLookups"`
	BySeverity     map[string]int        `json:"bySeverity"`
	ByTier         map[Tier]int          `json:"byTier"`
}

// Intel is what Analyze needs from intel.Service; nil means no intel.
type Intel interface {
	Enabled() bool
	ProductCVEs(ctx context.Context, cpe string) ([]intel.CVE, bool, error)
	Request(ctx context.Context, cpes []string) int
	KEVMap(ctx context.Context) (map[string]intel.KEV, error)
}

const (
	maxListedCVEs = 8
	certSoonDays  = 14
)

// Analyze builds the security report for one scan.
func Analyze(ctx context.Context, rep result.Report, services []fingerprint.Service, in Intel) Report {
	out := Report{Services: services, Findings: []Finding{}, Notes: []string{}, BySeverity: map[string]int{}, ByTier: map[Tier]int{}}
	if out.Services == nil {
		out.Services = []fingerprint.Service{}
	}
	out.Findings = append(out.Findings, exposures(rep)...)
	out.Findings = append(out.Findings, configuration(rep, services)...)

	enabled := in != nil && in.Enabled()
	out.IntelEnabled = enabled
	if enabled {
		vf, notes, pending := versionFindings(ctx, services, in)
		out.Findings = append(out.Findings, vf...)
		out.Notes = append(out.Notes, notes...)
		out.PendingLookups = pending
	} else if hasVersioned(services) {
		if in == nil {
			out.Notes = append(out.Notes, "Vulnerability intelligence needs the history database, which is unavailable, so detected versions were not checked against known CVEs.")
		} else {
			out.Notes = append(out.Notes, "Vulnerability intelligence is off, so detected versions were not checked against known CVEs. Turn it on in Settings.")
		}
	}
	if rep.Ports == nil {
		out.Notes = append(out.Notes, "No port scan ran, so exposed services could not be checked. Include the Ports check for a full picture.")
	}

	sort.SliceStable(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) > sevRank(b.Severity)
		}
		if tierRank(a.Tier) != tierRank(b.Tier) {
			return tierRank(a.Tier) > tierRank(b.Tier)
		}
		return a.Port < b.Port
	})
	for _, f := range out.Findings {
		out.BySeverity[f.Severity]++
		out.ByTier[f.Tier]++
	}
	return out
}

func hasVersioned(services []fingerprint.Service) bool {
	for _, s := range services {
		if s.Version != "" && len(s.CPEs) > 0 {
			return true
		}
	}
	return false
}

// ---- exposure ----

type exposureRule struct {
	name, severity, why, fix string
}

const notAVuln = " An exposed service is not a vulnerability by itself; the risk is who can reach it."

var exposureRules = map[int]exposureRule{
	21:    {"FTP", "medium", "FTP sends usernames, passwords and files unencrypted.", "Use SFTP or FTPS instead, or restrict FTP to trusted networks."},
	23:    {"Telnet", "high", "Telnet sends everything, including passwords, unencrypted and is a common target for automated attacks.", "Disable Telnet and use SSH."},
	135:   {"Microsoft RPC", "medium", "RPC endpoints are meant for internal networks and have a long history of remotely exploitable flaws.", "Block port 135 at the firewall for untrusted networks."},
	139:   {"NetBIOS", "medium", "NetBIOS session service exposes Windows file sharing features meant for local networks.", "Block NetBIOS at the firewall for untrusted networks."},
	445:   {"SMB", "high", "Windows file sharing reachable from untrusted networks has been the entry point of major worms such as WannaCry.", "Block port 445 from untrusted networks and keep Windows fully patched."},
	1433:  {"Microsoft SQL Server", "high", "Databases should not be reachable directly; exposed ones are brute-forced and exploited routinely.", "Keep the database on a private network and allow only the application servers that need it."},
	1521:  {"Oracle Database", "high", "Databases should not be reachable directly.", "Restrict the listener to the application servers that need it."},
	2375:  {"Docker API (no TLS)", "critical", "An unauthenticated Docker API gives anyone who reaches it full control of the host.", "Never expose port 2375; use the local socket or TLS client certificates on 2376."},
	3306:  {"MySQL", "high", "Databases should not be reachable directly; exposed ones are brute-forced and exploited routinely.", "Bind MySQL to localhost or a private network and firewall it."},
	3389:  {"Remote Desktop", "high", "Internet-facing RDP is one of the most common ransomware entry points.", "Put RDP behind a VPN or gateway, require Network Level Authentication and MFA."},
	5432:  {"PostgreSQL", "high", "Databases should not be reachable directly.", "Bind PostgreSQL to a private address and limit pg_hba.conf to known clients."},
	5900:  {"VNC", "high", "VNC is often weakly authenticated and unencrypted.", "Tunnel VNC through SSH or a VPN instead of exposing it."},
	6379:  {"Redis", "high", "Redis has no authentication by default and an exposed instance can be taken over.", "Bind Redis to localhost, enable protected mode and a password, or firewall it."},
	9200:  {"Elasticsearch", "high", "Exposed Elasticsearch clusters are a frequent source of data leaks.", "Enable security (authentication) and keep the cluster on a private network."},
	11211: {"Memcached", "high", "Exposed memcached leaks cached data and has been abused for large DDoS amplification.", "Bind memcached to localhost or a private network."},
	27017: {"MongoDB", "high", "Exposed MongoDB instances are routinely wiped and held for ransom.", "Enable authentication and bind MongoDB to a private network."},
}

func exposures(rep result.Report) []Finding {
	var out []Finding
	for _, p := range rep.Ports.OpenPorts() {
		rule, ok := exposureRules[p.Port]
		if !ok {
			continue
		}
		out = append(out, Finding{
			ID: fmt.Sprintf("exposure:%d", p.Port), Tier: TierExposure, Severity: rule.severity, Port: p.Port, Service: rule.name,
			Title:       fmt.Sprintf("%s is reachable on port %d", rule.name, p.Port),
			Evidence:    fmt.Sprintf("Port %d accepted a TCP connection from this scanner.", p.Port),
			Explanation: rule.why + notAVuln, Remediation: rule.fix,
		})
	}
	return out
}

// ---- configuration ----

func configuration(rep result.Report, services []fingerprint.Service) []Finding {
	var out []Finding
	if t := rep.TLS; t != nil && t.Status != result.StatusSkipped {
		var leaf *result.Certificate
		if len(t.Certificates) > 0 {
			leaf = &t.Certificates[0]
		}
		switch {
		case t.VerifyError != nil:
			f := Finding{
				ID: "tls:verify", Tier: TierConfiguration, Severity: "high", Service: "TLS",
				Title:       "The TLS certificate does not validate",
				Evidence:    t.VerifyError.Message,
				Explanation: "Browsers and API clients will refuse the connection or show a warning, and users who click through can't tell a real server from an impersonator.",
				Remediation: "Install a certificate from a trusted authority that covers this host name, with the full intermediate chain, and renew it before it expires.",
			}
			if leaf != nil && leaf.Expired {
				f.Title = "The TLS certificate has expired"
				f.Evidence = fmt.Sprintf("The certificate expired on %s.", leaf.NotAfter.Format("2006-01-02"))
			}
			out = append(out, f)
		case leaf != nil && leaf.DaysUntilExpiry <= certSoonDays && leaf.DaysUntilExpiry >= 0:
			out = append(out, Finding{
				ID: "tls:expiry", Tier: TierConfiguration, Severity: "medium", Service: "TLS",
				Title:       fmt.Sprintf("The TLS certificate expires in %d days", leaf.DaysUntilExpiry),
				Evidence:    fmt.Sprintf("Valid until %s.", leaf.NotAfter.Format("2006-01-02")),
				Explanation: "When it expires, browsers and clients will refuse the connection. Automated renewal can fail silently.",
				Remediation: "Renew the certificate now and check that automatic renewal works.",
			})
		}
	}
	if h := rep.HTTP; h != nil && h.Status == result.StatusOK && strings.HasPrefix(h.URL, "http://") {
		final := h.FinalURL
		if final == "" {
			final = h.URL
		}
		if strings.HasPrefix(final, "http://") {
			out = append(out, Finding{
				ID: "http:plain", Tier: TierConfiguration, Severity: "low", Service: "HTTP",
				Title:       "The site is served over plain HTTP",
				Evidence:    fmt.Sprintf("%s answered %d without redirecting to HTTPS.", h.URL, h.StatusCode),
				Explanation: "Traffic, cookies and form data can be read or changed by anyone on the network path.",
				Remediation: "Serve the site over HTTPS and redirect HTTP requests to it.",
			})
		}
	}
	for _, s := range services {
		if s.Source == "http-header" && s.Version != "" {
			out = append(out, Finding{
				ID: fmt.Sprintf("disclosure:%d:%s", s.Port, s.Product), Tier: TierConfiguration, Severity: "info", Port: s.Port, Service: s.Name,
				Title:       fmt.Sprintf("The web server discloses its exact version (%s)", s.Label()),
				Evidence:    s.Evidence,
				Explanation: "Publishing the exact version lets attackers look up matching exploits without probing.",
				Remediation: "Hide the version (for example server_tokens off in nginx, ServerTokens Prod in Apache).",
			})
		}
	}
	return out
}

// ---- version matches ----

func versionFindings(ctx context.Context, services []fingerprint.Service, in Intel) ([]Finding, []string, int) {
	var out []Finding
	var notes []string
	var need []string
	kev, _ := in.KEVMap(ctx)
	for _, s := range services {
		if len(s.CPEs) == 0 {
			continue
		}
		if s.Version == "" {
			notes = append(notes, fmt.Sprintf("%s on port %d does not reveal its version, so it could not be checked against CVEs (hiding it is good practice).", s.Name, s.Port))
			continue
		}
		matched := map[string]intel.CVE{}
		missing := false
		for _, cpe := range s.CPEs {
			cves, looked, err := in.ProductCVEs(ctx, cpe)
			if err != nil || !looked {
				missing = true
				need = append(need, cpe)
				continue
			}
			need = append(need, cpe) // refreshes stale lookups; fresh ones are skipped
			for _, c := range intel.MatchingCVEs(cves, cpe, s.Version) {
				matched[c.ID] = c
			}
		}
		if missing && len(matched) == 0 {
			continue // the lookup is pending; reported through PendingLookups
		}
		if len(matched) == 0 {
			continue
		}
		out = append(out, versionFinding(s, matched, kev))
	}
	pending := in.Request(ctx, need)
	if pending > 0 {
		notes = append(notes, fmt.Sprintf("Looking up known CVEs for %d detected product(s); results appear here when the lookup finishes.", pending))
	}
	return out, notes, pending
}

func versionFinding(s fingerprint.Service, matched map[string]intel.CVE, kev map[string]intel.KEV) Finding {
	refs := make([]CVERef, 0, len(matched))
	exploited, ransomware := 0, false
	var actions []string
	for _, c := range matched {
		r := CVERef{ID: c.ID, Severity: c.Severity, Score: c.Score, KEV: c.KEV, Summary: shorten(c.Description, 220), Published: c.Published, URL: c.URL()}
		if k, ok := kev[c.ID]; ok {
			r.KEV, r.Ransomware = true, k.Ransomware
			due := k.DueDate
			r.KEVDue = &due
			if k.Action != "" {
				actions = append(actions, k.Action)
			}
		}
		if r.KEV {
			exploited++
		}
		ransomware = ransomware || r.Ransomware
		refs = append(refs, r)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].KEV != refs[j].KEV {
			return refs[i].KEV
		}
		si, sj := score(refs[i]), score(refs[j])
		if si != sj {
			return si > sj
		}
		return refs[i].ID > refs[j].ID
	})
	sev := "low"
	for _, r := range refs {
		if sevRank(r.Severity) > sevRank(sev) {
			sev = r.Severity
		}
	}
	f := Finding{
		ID: fmt.Sprintf("cve:%d:%s", s.Port, s.Product), Tier: TierVersionMatch, Severity: sev, Port: s.Port, Service: s.Label(),
		Title:    fmt.Sprintf("%s matches %d published CVE%s", s.Label(), len(refs), plural(len(refs))),
		Evidence: fmt.Sprintf("Port %d announced %q (%s).", s.Port, s.Evidence, s.Source),
		Explanation: "The announced version falls inside the affected range of these CVEs. The version comes from the service's own " +
			"banner: Linux distributions often backport fixes without changing it, so confirm the installed package's patch level before treating this as confirmed.",
		Remediation: fmt.Sprintf("Upgrade %s to a release outside the affected ranges, or confirm that your distribution's security updates cover these CVEs.", s.Name),
	}
	if exploited > 0 {
		f.Tier = TierKnownExploited
		if sevRank(f.Severity) < sevRank("high") {
			f.Severity = "high"
		}
		f.Title = fmt.Sprintf("%s matches %d CVE%s, %d known to be exploited", s.Label(), len(refs), plural(len(refs)), exploited)
		f.Explanation += fmt.Sprintf(" CISA lists %d of them as exploited in the wild", exploited)
		if ransomware {
			f.Explanation += ", including in ransomware campaigns"
		}
		f.Explanation += ", so treat this as a priority."
		if len(actions) > 0 {
			f.Remediation += " CISA's required action: " + actions[0]
		}
		f.References = append(f.References, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
	}
	if len(refs) > maxListedCVEs {
		f.MoreCVEs = len(refs) - maxListedCVEs
		refs = refs[:maxListedCVEs]
	}
	f.CVEs = refs
	return f
}

func score(r CVERef) float64 {
	if r.Score == nil {
		return 0
	}
	return *r.Score
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return strings.TrimSpace(string(r[:n])) + "…"
	}
	return s
}
