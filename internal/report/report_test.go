package report

import (
	"strings"
	"testing"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/analyzer"
	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/models"
	"github.com/dirirahmed/Net-Pulse/internal/result"
	"github.com/dirirahmed/Net-Pulse/internal/security"
)

func sample() Data {
	t0 := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	score := 9.8
	evil := fingerprint.Service{Port: 21, Protocol: "ftp", Name: "vsftpd", Version: "2.3.4", Confidence: "high", Source: "banner",
		Evidence: `220 <script>alert("x")</script>`}
	return Data{
		Generated: t0.Add(time.Hour), Version: "v3.2.0",
		Scan: models.ScanSummary{ID: 7, Time: t0, Target: "example.com", Host: "example.com"},
		Report: result.Report{Target: result.Target{Raw: "example.com", Host: "example.com"}, StartedAt: t0,
			Ports: &result.PortScanResult{Scanned: 3, Open: 1, Results: []result.PortResult{{Port: 21, Status: result.StatusOpen}}}},
		Security: security.Report{
			Services: []fingerprint.Service{evil},
			Findings: []security.Finding{{ID: "cve:21:vsftpd", Tier: security.TierKnownExploited, Severity: "critical", Title: "vsftpd 2.3.4 matches 1 CVE",
				Evidence: evil.Evidence, Explanation: "x", Remediation: "Upgrade.",
				CVEs: []security.CVERef{{ID: "CVE-2011-2523", Severity: "critical", Score: &score, KEV: true, URL: "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"}}}},
			BySeverity: map[string]int{"critical": 1}, Notes: []string{"a note"},
		},
		System:   &System{Host: models.HostInfo{Hostname: "DESKTOP"}, Health: analyzer.HealthReport{Overall: 50, Grade: "Poor"}, Disks: []models.DiskStats{{Mountpoint: "C:", FreeBytes: 5 << 30, TotalBytes: 232 << 30, FreePercent: 2.4}}},
		Previous: &models.ScanSummary{ID: 3, Time: t0.Add(-24 * time.Hour)},
		Diff:     &security.Diff{Summary: "1 newly open port.", OpenedPorts: []int{21}},
	}
}

func TestRenderEscapesUntrustedText(t *testing.T) {
	out, err := Render(sample())
	if err != nil {
		t.Fatal(err)
	}
	html := string(out)
	if strings.Contains(html, `<script>alert`) {
		t.Fatal("banner text was not escaped")
	}
	if !strings.Contains(html, `&lt;script&gt;`) {
		t.Error("escaped banner missing")
	}
	if strings.Contains(html, "<script") {
		t.Error("the report must contain no scripts")
	}
	for _, want := range []string{"Security report: example.com", "Known exploited", "CVE-2011-2523", "9.8", "1 newly open port.", "scan #3",
		"DESKTOP", "50 / 100 (Poor)", "5.0 GB free of 232.0 GB", "a note", "Save as PDF"} {
		if !strings.Contains(strings.ToLower(html), strings.ToLower(want)) {
			t.Errorf("report missing %q", want)
		}
	}
}

func TestRenderWithoutOptionalParts(t *testing.T) {
	d := sample()
	d.System, d.Diff, d.Previous, d.Security = nil, nil, nil, security.Report{BySeverity: map[string]int{}}
	out, err := Render(d)
	if err != nil {
		t.Fatal(err)
	}
	html := string(out)
	if !strings.Contains(html, "No security findings") || strings.Contains(html, "Changes since") || strings.Contains(html, "<h2>Device</h2>") {
		t.Error("optional sections should be left out cleanly")
	}
}

func TestFilename(t *testing.T) {
	d := sample()
	d.Scan.Host = "evil/../host name"
	if got := Filename(d); got != "netpulse-report-evil-..-host-name-2026-12-11.html" {
		t.Errorf("filename = %q", got)
	}
}
