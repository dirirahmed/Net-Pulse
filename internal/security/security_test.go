package security

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/intel"
	"github.com/dirirahmed/Net-Pulse/internal/result"
)

const sshCPE = "cpe:2.3:a:openbsd:openssh"

func fp(v float64) *float64 { return &v }

func rule(start, end string) []intel.CPEMatch {
	return []intel.CPEMatch{{Criteria: sshCPE + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionStartIncluding: start, VersionEndExcluding: end}}
}

// fakeIntel serves a fixed CVE list for OpenSSH.
type fakeIntel struct {
	enabled   bool
	looked    bool
	requested []string
	kev       map[string]intel.KEV
}

func (f *fakeIntel) Enabled() bool { return f.enabled }
func (f *fakeIntel) ProductCVEs(_ context.Context, cpe string) ([]intel.CVE, bool, error) {
	if !f.looked || cpe != sshCPE {
		return nil, false, nil
	}
	return []intel.CVE{
		{ID: "CVE-2024-6387", Severity: "high", Score: fp(8.1), Description: "regreSSHion", Matches: rule("8.5", "9.8")},
		{ID: "CVE-2023-38408", Severity: "critical", Score: fp(9.8), Description: "agent forwarding", Matches: rule("", "9.3")},
		{ID: "CVE-2021-41617", Severity: "medium", Score: fp(7.0), Description: "privsep", Matches: rule("6.2", "8.8")},
	}, true, nil
}
func (f *fakeIntel) Request(_ context.Context, cpes []string) int {
	f.requested = append(f.requested, cpes...)
	if f.looked {
		return 0
	}
	return len(cpes)
}
func (f *fakeIntel) KEVMap(context.Context) (map[string]intel.KEV, error) { return f.kev, nil }

func ports(open ...int) *result.PortScanResult {
	r := &result.PortScanResult{}
	for _, p := range []int{22, 80, 443, 3389, 6379} {
		st := result.StatusClosed
		for _, o := range open {
			if o == p {
				st = result.StatusOpen
			}
		}
		r.Results = append(r.Results, result.PortResult{Port: p, Status: st})
	}
	return r
}

func sshService(version string) fingerprint.Service {
	s := fingerprint.Parse("ssh", []byte("SSH-2.0-OpenSSH_"+version+"\r\n"))
	s.Port = 22
	return s
}

func find(r Report, id string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].ID == id {
			return &r.Findings[i]
		}
	}
	return nil
}

func TestExposureIsNotAVulnerability(t *testing.T) {
	r := Analyze(context.Background(), result.Report{Ports: ports(22, 3389, 6379)}, nil, nil)
	rdp := find(r, "exposure:3389")
	if rdp == nil || rdp.Tier != TierExposure || rdp.Severity != "high" || !strings.Contains(rdp.Explanation, "not a vulnerability by itself") {
		t.Fatalf("rdp = %+v", rdp)
	}
	if find(r, "exposure:22") != nil {
		t.Error("SSH is a normal service to expose; no exposure finding expected")
	}
	if r.ByTier[TierExposure] != 2 || r.BySeverity["high"] != 2 {
		t.Errorf("counts = %v %v", r.ByTier, r.BySeverity)
	}
}

func TestVersionMatchIsEvidenceNotProof(t *testing.T) {
	in := &fakeIntel{enabled: true, looked: true}
	r := Analyze(context.Background(), result.Report{Ports: ports(22)}, []fingerprint.Service{sshService("8.2p1")}, in)
	f := find(r, "cve:22:openssh")
	if f == nil || f.Tier != TierVersionMatch {
		t.Fatalf("finding = %+v", f)
	}
	// 8.2p1: inside <9.3 and 6.2-8.8, outside 8.5-9.8.
	if len(f.CVEs) != 2 || f.CVEs[0].ID != "CVE-2023-38408" || f.Severity != "critical" {
		t.Errorf("cves = %+v severity %s", f.CVEs, f.Severity)
	}
	if !strings.Contains(f.Explanation, "backport") || !strings.Contains(f.Evidence, "OpenSSH_8.2p1") {
		t.Errorf("explanation/evidence = %q / %q", f.Explanation, f.Evidence)
	}
	if f.Title != "OpenSSH 8.2p1 matches 2 published CVEs" {
		t.Errorf("title = %q", f.Title)
	}
}

func TestKnownExploitedEscalates(t *testing.T) {
	in := &fakeIntel{enabled: true, looked: true, kev: map[string]intel.KEV{
		"CVE-2021-41617": {CVE: "CVE-2021-41617", Ransomware: true, Action: "Apply updates per vendor instructions.", DueDate: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)},
	}}
	r := Analyze(context.Background(), result.Report{}, []fingerprint.Service{sshService("8.2p1")}, in)
	f := find(r, "cve:22:openssh")
	if f == nil || f.Tier != TierKnownExploited || f.CVEs[0].ID != "CVE-2021-41617" || !f.CVEs[0].Ransomware {
		t.Fatalf("finding = %+v", f)
	}
	if !strings.Contains(f.Title, "1 known to be exploited") || !strings.Contains(f.Explanation, "ransomware") || !strings.Contains(f.Remediation, "CISA's required action") {
		t.Errorf("text = %q / %q / %q", f.Title, f.Explanation, f.Remediation)
	}
}

func TestNoFindingWithoutAVersion(t *testing.T) {
	in := &fakeIntel{enabled: true, looked: true}
	hidden := fingerprint.Parse("ssh", []byte("SSH-2.0-OpenSSH\r\n"))
	hidden.Port, hidden.Name, hidden.CPEs, hidden.Product = 22, "OpenSSH", []string{sshCPE}, "openssh"
	r := Analyze(context.Background(), result.Report{}, []fingerprint.Service{hidden}, in)
	if len(r.Findings) != 0 || !strings.Contains(strings.Join(r.Notes, " "), "does not reveal its version") {
		t.Errorf("findings=%+v notes=%v", r.Findings, r.Notes)
	}
}

func TestPendingLookupAndIntelOff(t *testing.T) {
	in := &fakeIntel{enabled: true}
	r := Analyze(context.Background(), result.Report{}, []fingerprint.Service{sshService("8.2p1")}, in)
	if r.PendingLookups != 1 || len(r.Findings) != 0 || len(in.requested) != 1 || in.requested[0] != sshCPE {
		t.Errorf("pending=%d findings=%d requested=%v", r.PendingLookups, len(r.Findings), in.requested)
	}
	r = Analyze(context.Background(), result.Report{}, []fingerprint.Service{sshService("8.2p1")}, &fakeIntel{})
	if r.IntelEnabled || !strings.Contains(strings.Join(r.Notes, " "), "Turn it on in Settings") {
		t.Errorf("intel off: %+v", r)
	}
	r = Analyze(context.Background(), result.Report{}, []fingerprint.Service{sshService("8.2p1")}, nil)
	if !strings.Contains(strings.Join(r.Notes, " "), "history database, which is unavailable") {
		t.Errorf("intel unavailable: %+v", r.Notes)
	}
}

func TestConfigurationFindings(t *testing.T) {
	expired := result.Report{TLS: &result.TLSResult{Status: result.StatusError, VerifyError: &result.ProbeError{Message: "x509: certificate has expired"},
		Certificates: []result.Certificate{{Expired: true, NotAfter: time.Date(2015, 4, 12, 0, 0, 0, 0, time.UTC)}}}}
	if f := find(Analyze(context.Background(), expired, nil, nil), "tls:verify"); f == nil || f.Title != "The TLS certificate has expired" || f.Severity != "high" {
		t.Errorf("expired = %+v", f)
	}
	soon := result.Report{TLS: &result.TLSResult{Status: result.StatusOK, Verified: true, Certificates: []result.Certificate{{DaysUntilExpiry: 5}}}}
	if f := find(Analyze(context.Background(), soon, nil, nil), "tls:expiry"); f == nil || f.Severity != "medium" {
		t.Errorf("expiring = %+v", f)
	}
	plain := result.Report{HTTP: &result.HTTPResult{Status: result.StatusOK, URL: "http://example.com/", StatusCode: 200}}
	if f := find(Analyze(context.Background(), plain, nil, nil), "http:plain"); f == nil {
		t.Error("plain HTTP not reported")
	}
	redirected := result.Report{HTTP: &result.HTTPResult{Status: result.StatusOK, URL: "http://example.com/", FinalURL: "https://example.com/", StatusCode: 200}}
	if f := find(Analyze(context.Background(), redirected, nil, nil), "http:plain"); f != nil {
		t.Error("a redirect to HTTPS is fine")
	}
	svc := fingerprint.FromHTTP(&result.HTTPResult{Status: result.StatusOK, Headers: map[string]string{"Server": "nginx/1.18.0"}}, 443)
	if f := find(Analyze(context.Background(), result.Report{}, svc, nil), "disclosure:443:nginx"); f == nil || f.Severity != "info" {
		t.Errorf("disclosure = %+v", f)
	}
}

func TestFindingsSortedMostSevereFirst(t *testing.T) {
	in := &fakeIntel{enabled: true, looked: true}
	r := Analyze(context.Background(), result.Report{Ports: ports(22, 3389)}, []fingerprint.Service{sshService("8.2p1")}, in)
	if r.Findings[0].Severity != "critical" || r.Findings[1].ID != "exposure:3389" {
		t.Errorf("order = %s, %s", r.Findings[0].ID, r.Findings[1].ID)
	}
}

func snapshot(open []int, version string, in Intel) Snapshot {
	rep := result.Report{Target: result.Target{Host: "example.com"}, Ports: ports(open...)}
	svcs := []fingerprint.Service{}
	if version != "" {
		svcs = append(svcs, sshService(version))
	}
	return Snapshot{Report: rep, Services: svcs, Security: Analyze(context.Background(), rep, svcs, in)}
}

func TestCompare(t *testing.T) {
	in := &fakeIntel{enabled: true, looked: true}
	before := snapshot([]int{22, 3389}, "8.2p1", in)
	after := snapshot([]int{22, 443}, "9.9", in)
	d := Compare(before, after)
	if len(d.OpenedPorts) != 1 || d.OpenedPorts[0] != 443 || len(d.ClosedPorts) != 1 || d.ClosedPorts[0] != 3389 {
		t.Errorf("ports opened=%v closed=%v", d.OpenedPorts, d.ClosedPorts)
	}
	if len(d.ServiceChanges) != 1 || d.ServiceChanges[0].Before != "OpenSSH 8.2p1" || d.ServiceChanges[0].After != "OpenSSH 9.9" {
		t.Errorf("services = %+v", d.ServiceChanges)
	}
	// RDP exposure and the 8.2p1 CVE match are resolved; 9.9 matches nothing.
	if len(d.ResolvedFindings) != 2 || len(d.NewFindings) != 0 {
		t.Errorf("new=%d resolved=%d", len(d.NewFindings), len(d.ResolvedFindings))
	}
	if !d.SameHost || d.Summary != "1 newly open port, 1 port closed, 1 service changed version, 2 findings resolved." {
		t.Errorf("summary = %q", d.Summary)
	}
	if s := Compare(before, before); s.Summary != "No security-relevant changes between these scans." {
		t.Errorf("same scan: %q", s.Summary)
	}
}

func TestCompareIgnoresPortsTheOtherScanDidNotProbe(t *testing.T) {
	small := Snapshot{Report: result.Report{Target: result.Target{Host: "h"}, Ports: &result.PortScanResult{Results: []result.PortResult{{Port: 22, Status: result.StatusOpen}}}}}
	big := Snapshot{Report: result.Report{Target: result.Target{Host: "h"}, Ports: ports(22, 443)}}
	if d := Compare(small, big); len(d.OpenedPorts) != 0 {
		t.Errorf("443 was never probed before, so it isn't 'newly open': %v", d.OpenedPorts)
	}
}
