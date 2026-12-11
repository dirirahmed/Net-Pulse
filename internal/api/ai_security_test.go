package api

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dirirahmed/Net-Pulse/internal/config"
)

func TestAskIncludesSecurityScansWithoutAddresses(t *testing.T) {
	cfg := config.NewStore(filepath.Join(t.TempDir(), "config.json"), config.Default())
	n := &fakeNetwork{cfg: cfg}
	in := &fakeIntel{enabled: true, looked: true}
	fa := &fakeAssistant{enabled: true}
	s := New(&fakeSource{snap: sampleSnapshot(), points: busySeries()}, cfg, nil, nil).WithNetwork(n).WithIntel(in).WithScans(newMemScans())
	s.WithAssistant(fa)
	h := s.Handler()

	n.outcome = outcome("8.2p1", 22, 3389)
	for range 2 {
		if rec := do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader); rec.Code != 200 {
			t.Fatalf("scan: %d %s", rec.Code, rec.Body)
		}
	}
	if rec := do(t, h, "POST", "/api/ai/ask", `{"question":"Is my server vulnerable?"}`, jsonHeader); rec.Code != 200 {
		t.Fatalf("ask: %d %s", rec.Code, rec.Body)
	}
	sec := fa.got.Data.Security
	if sec == nil || !sec.IntelEnabled || len(sec.RecentScans) != 2 {
		t.Fatalf("security context = %+v", sec)
	}
	newest := sec.RecentScans[0]
	if newest.ScanID != 2 || newest.Host != "Host A" || sec.RecentScans[1].Host != "Host A" {
		t.Errorf("scans must be newest first with stable host labels: %+v", sec.RecentScans)
	}
	if len(newest.OpenPorts) != 2 || newest.PortsScanned != 2 || newest.FindingsByTier["version_match"] != 1 || newest.FindingsByTier["exposure"] != 1 {
		t.Errorf("scan summary = %+v", newest)
	}
	f := newest.Findings[0]
	if f.Tier != "version_match" || len(f.CVEs) != 1 || f.CVEs[0].ID != "CVE-2023-38408" || f.CVEs[0].CVSS == nil {
		t.Errorf("finding = %+v", f)
	}
	if len(newest.Services) != 1 || newest.Services[0].Software != "OpenSSH" || newest.Services[0].Version != "8.2p1" {
		t.Errorf("services = %+v", newest.Services)
	}
	data, _ := json.Marshal(fa.got.Data)
	if strings.Contains(string(data), "example.com") || strings.Contains(string(data), "SSH-2.0") {
		t.Errorf("scan targets and raw banners must not reach the model: %s", data)
	}
}

func TestAskWithoutScanHistory(t *testing.T) {
	fa := &fakeAssistant{enabled: true}
	h := newHandler(t, &fakeSource{snap: sampleSnapshot(), points: busySeries()}, fa)
	if rec := do(t, h, "POST", "/api/ai/ask", `{"question":"Is my server vulnerable?"}`, jsonHeader); rec.Code != 200 {
		t.Fatalf("ask: %d %s", rec.Code, rec.Body)
	}
	if fa.got.Data.Security != nil {
		t.Errorf("no scan store means no security context, got %+v", fa.got.Data.Security)
	}
}
