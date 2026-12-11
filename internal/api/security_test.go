package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/config"
	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/intel"
	"github.com/dirirahmed/Net-Pulse/internal/models"
	"github.com/dirirahmed/Net-Pulse/internal/netwatch"
	"github.com/dirirahmed/Net-Pulse/internal/result"
	"github.com/dirirahmed/Net-Pulse/internal/security"
)

var errScanNotFound = errors.New("not found")

type memScans struct {
	mu   sync.Mutex
	next int64
	recs map[int64]models.ScanRecord
}

func newMemScans() *memScans { return &memScans{recs: map[int64]models.ScanRecord{}} }

func (m *memScans) SaveScan(_ context.Context, r models.ScanRecord) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	r.ID = m.next
	m.recs[r.ID] = r
	return r.ID, nil
}
func (m *memScans) GetScan(_ context.Context, id int64, owner string) (models.ScanRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[id]
	if !ok || r.Owner != owner {
		return r, errScanNotFound
	}
	return r, nil
}
func (m *memScans) ListScans(_ context.Context, owner string, limit int) ([]models.ScanSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []models.ScanSummary{}
	for id := m.next; id > 0 && len(out) < limit; id-- {
		if r, ok := m.recs[id]; ok && r.Owner == owner {
			out = append(out, r.ScanSummary)
		}
	}
	return out, nil
}
func (m *memScans) UpdateScanFindings(_ context.Context, id int64, n int, worst string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.recs[id]
	r.Findings, r.Worst = n, worst
	m.recs[id] = r
	return nil
}
func (m *memScans) DeleteScan(_ context.Context, id int64, owner string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.recs[id]; !ok || r.Owner != owner {
		return errScanNotFound
	}
	delete(m.recs, id)
	return nil
}

const sshCPE = "cpe:2.3:a:openbsd:openssh"

type fakeIntel struct {
	enabled bool
	looked  bool
	synced  int
	kicked  int
}

func (f *fakeIntel) Enabled() bool   { return f.enabled }
func (f *fakeIntel) Available() bool { return true }
func (f *fakeIntel) ProductCVEs(_ context.Context, cpe string) ([]intel.CVE, bool, error) {
	if !f.looked || cpe != sshCPE {
		return nil, false, nil
	}
	score := 9.8
	return []intel.CVE{{ID: "CVE-2023-38408", Severity: "critical", Score: &score, Description: "agent",
		Matches: []intel.CPEMatch{{Criteria: sshCPE + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndExcluding: "9.3"}}}}, true, nil
}
func (f *fakeIntel) Request(context.Context, []string) int {
	if f.looked {
		return 0
	}
	return 1
}
func (f *fakeIntel) KEVMap(context.Context) (map[string]intel.KEV, error) {
	return map[string]intel.KEV{}, nil
}
func (f *fakeIntel) Status() intel.Status {
	return intel.Status{Enabled: f.enabled, Available: true, Sources: []intel.SourceStatus{{Source: "kev", Items: 1}}}
}
func (f *fakeIntel) SyncNow() { f.synced++ }
func (f *fakeIntel) Kick()    { f.kicked++ }
func (f *fakeIntel) Summary(context.Context) (intel.Summary, error) {
	return intel.Summary{Days: 30, Total: 12, KEVTotal: 3}, nil
}
func (f *fakeIntel) QueryCVEs(_ context.Context, q intel.CVEQuery) ([]intel.CVE, int, error) {
	if len(q.Severity) != 2 || q.Severity[0] != "critical" || !q.KEVOnly || q.Text != "ssh" || q.Limit != 200 {
		return nil, 0, nil
	}
	return []intel.CVE{{ID: "CVE-1"}}, 1, nil
}
func (f *fakeIntel) QueryKEV(_ context.Context, q intel.KEVQuery) ([]intel.KEV, int, error) {
	if !q.RansomwareOnly || q.Since.IsZero() {
		return nil, 0, nil
	}
	return []intel.KEV{{CVE: "CVE-2"}}, 1, nil
}
func (f *fakeIntel) Advisories(context.Context, int) ([]intel.Advisory, error) {
	return []intel.Advisory{{Title: "a", Link: "https://a"}}, nil
}

// outcome is a scan of a host running OpenSSH 8.2p1 with RDP open.
func outcome(version string, open ...int) *netwatch.ScanOutcome {
	ports := &result.PortScanResult{}
	for _, p := range []int{22, 3389} {
		st := result.StatusClosed
		for _, o := range open {
			if o == p {
				st = result.StatusOpen
			}
		}
		ports.Results = append(ports.Results, result.PortResult{Port: p, Status: st})
		if st == result.StatusOpen {
			ports.Open++
		}
	}
	svc := fingerprint.Parse("ssh", []byte("SSH-2.0-OpenSSH_"+version+"\r\n"))
	svc.Port = 22
	return &netwatch.ScanOutcome{
		Report:   result.Report{Target: result.Target{Raw: "example.com", Host: "example.com"}, StartedAt: time.Now(), Ports: ports},
		Services: []fingerprint.Service{svc},
	}
}

func newSecurityServer(t *testing.T, demo bool) (http.Handler, *fakeNetwork, *fakeIntel, *memScans) {
	t.Helper()
	cfg := config.NewStore(filepath.Join(t.TempDir(), "config.json"), config.Default())
	n := &fakeNetwork{cfg: cfg}
	in := &fakeIntel{enabled: true, looked: true}
	scans := newMemScans()
	h := New(&fakeSource{snap: sampleSnapshot()}, cfg, nil, nil).WithNetwork(n).WithIntel(in).WithScans(scans).WithDemo(demo).Handler()
	return h, n, in, scans
}

func TestScanIsSavedWithSecurityFindings(t *testing.T) {
	h, n, _, scans := newSecurityServer(t, false)
	n.outcome = outcome("8.2p1", 22, 3389)
	rec := do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	got := decode[ScanResponse](t, rec)
	if got.ID != 1 || !got.Saved || len(got.Security.Findings) != 2 {
		t.Fatalf("response = id %d saved %v findings %+v", got.ID, got.Saved, got.Security.Findings)
	}
	if got.Security.Findings[0].Tier != security.TierVersionMatch || got.Security.Findings[1].ID != "exposure:3389" {
		t.Errorf("findings = %+v", got.Security.Findings)
	}
	if r := scans.recs[1]; r.Findings != 2 || r.Worst != "critical" || r.OpenPorts != 2 || r.Host != "example.com" {
		t.Errorf("stored summary = %+v", r.ScanSummary)
	}
	list := decode[ScanListResponse](t, do(t, h, "GET", "/api/scans", "", nil))
	if len(list.Scans) != 1 || list.Scans[0].ID != 1 {
		t.Errorf("list = %+v", list)
	}
	again := decode[ScanResponse](t, do(t, h, "GET", "/api/scans/1", "", nil))
	if len(again.Security.Findings) != 2 || again.Report.Target.Host != "example.com" {
		t.Errorf("get = %+v", again)
	}
	if rec := do(t, h, "GET", "/api/scans/99", "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/api/scans/abc", "", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad id: %d", rec.Code)
	}
}

func TestSavedScanIsReanalysedWithNewIntel(t *testing.T) {
	h, n, in, scans := newSecurityServer(t, false)
	in.looked = false // the product lookup hasn't finished yet
	n.outcome = outcome("8.2p1", 22)
	first := decode[ScanResponse](t, do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader))
	if first.Security.PendingLookups != 1 || len(first.Security.Findings) != 0 {
		t.Fatalf("first = %+v", first.Security)
	}
	in.looked = true
	later := decode[ScanResponse](t, do(t, h, "GET", "/api/scans/1", "", nil))
	if len(later.Security.Findings) != 1 || later.Security.PendingLookups != 0 {
		t.Errorf("after lookup = %+v", later.Security)
	}
	if scans.recs[1].Findings != 1 {
		t.Error("the stored finding count should follow the new analysis")
	}
}

func TestCompareScans(t *testing.T) {
	h, n, _, _ := newSecurityServer(t, false)
	n.outcome = outcome("8.2p1", 22, 3389)
	do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader)
	n.outcome = outcome("9.9", 22)
	n.outcome.Report.StartedAt = time.Now().Add(time.Hour)
	do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader)
	// Asked newest-first; the diff still reads old -> new.
	got := decode[CompareResponse](t, do(t, h, "GET", "/api/scans/compare?from=2&to=1", "", nil))
	if got.From.ID != 1 || got.To.ID != 2 {
		t.Errorf("order: from %d to %d", got.From.ID, got.To.ID)
	}
	d := got.Diff
	if len(d.ClosedPorts) != 1 || d.ClosedPorts[0] != 3389 || len(d.ServiceChanges) != 1 || len(d.ResolvedFindings) != 2 {
		t.Errorf("diff = %+v", d)
	}
	if rec := do(t, h, "GET", "/api/scans/compare?from=1&to=99", "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", rec.Code)
	}
}

func TestDemoScanHistoryIsPerVisitor(t *testing.T) {
	h, n, _, _ := newSecurityServer(t, true)
	n.outcome = outcome("8.2p1", 22)
	post := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/scan", strings.NewReader(`{"target": "example.com"}`))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	first := post(nil)
	cookies := first.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != visitorCookie || !cookies[0].HttpOnly || !validVisitor(cookies[0].Value) {
		t.Fatalf("cookie = %+v", cookies)
	}
	alice := cookies[0]
	post(alice)

	get := func(path string, c *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if c != nil {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// The first scan was made before the cookie existed, under that same new id.
	if l := decode[ScanListResponse](t, get("/api/scans", alice)); len(l.Scans) != 2 {
		t.Errorf("alice sees %d scans", len(l.Scans))
	}
	bob := &http.Cookie{Name: visitorCookie, Value: strings.Repeat("ab", visitorIDBytes)}
	if l := decode[ScanListResponse](t, get("/api/scans", bob)); len(l.Scans) != 0 {
		t.Errorf("bob sees alice's scans: %+v", l.Scans)
	}
	if rec := get("/api/scans/1", bob); rec.Code != http.StatusNotFound {
		t.Errorf("bob reading alice's scan: %d", rec.Code)
	}
	forged := &http.Cookie{Name: visitorCookie, Value: "not-hex"}
	if rec := get("/api/scans", forged); len(rec.Result().Cookies()) != 1 {
		t.Error("an invalid visitor id should be replaced")
	}
}

func TestLocalModeSetsNoCookie(t *testing.T) {
	h, n, _, _ := newSecurityServer(t, false)
	n.outcome = outcome("8.2p1", 22)
	if rec := do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader); len(rec.Result().Cookies()) != 0 {
		t.Error("no cookies outside the demo")
	}
}

func TestIntelEndpoints(t *testing.T) {
	h, _, in, _ := newSecurityServer(t, false)
	if s := decode[intel.Status](t, do(t, h, "GET", "/api/intel/status", "", nil)); !s.Enabled || len(s.Sources) != 1 {
		t.Errorf("status = %+v", s)
	}
	if s := decode[IntelSummaryResponse](t, do(t, h, "GET", "/api/intel/summary", "", nil)); s.Summary.Total != 12 || !s.Status.Enabled {
		t.Errorf("summary = %+v", s)
	}
	cves := decode[CVEListResponse](t, do(t, h, "GET", "/api/intel/cves?severity=critical,high,bogus&kev=1&q=ssh&limit=5000", "", nil))
	if cves.Total != 1 || cves.Days != 30 {
		t.Errorf("cves = %+v (severity filter, kev, text and the 200 limit cap must reach the store)", cves)
	}
	if k := decode[KEVListResponse](t, do(t, h, "GET", "/api/intel/kev?ransomware=1&days=90", "", nil)); k.Total != 1 {
		t.Errorf("kev = %+v", k)
	}
	if a := decode[AdvisoryListResponse](t, do(t, h, "GET", "/api/intel/advisories", "", nil)); len(a.Advisories) != 1 {
		t.Errorf("advisories = %+v", a)
	}
	if rec := do(t, h, "POST", "/api/intel/sync", "{}", jsonHeader); rec.Code != http.StatusAccepted || in.synced != 1 {
		t.Errorf("sync: %d synced=%d", rec.Code, in.synced)
	}
	in.enabled = false
	if rec := do(t, h, "POST", "/api/intel/sync", "{}", jsonHeader); rec.Code != http.StatusConflict {
		t.Errorf("sync while disabled: %d", rec.Code)
	}
}

func TestDemoCannotForceIntelSync(t *testing.T) {
	h, _, in, _ := newSecurityServer(t, true)
	if rec := do(t, h, "POST", "/api/intel/sync", "{}", jsonHeader); rec.Code != http.StatusForbidden || in.synced != 0 {
		t.Errorf("demo sync: %d", rec.Code)
	}
}

func TestSettingsSaveWakesIntel(t *testing.T) {
	h, _, in, _ := newSecurityServer(t, false)
	body := `{"intel": {"enabled": true, "cveDays": 30, "refreshHours": 24}}`
	if rec := do(t, h, "PUT", "/api/settings", body, jsonHeader); rec.Code != 200 || in.kicked != 1 {
		t.Errorf("settings: %d kicked=%d: %s", rec.Code, in.kicked, rec.Body)
	}
}

func TestScanWithoutHistoryStillAnalyses(t *testing.T) {
	cfg := config.NewStore(filepath.Join(t.TempDir(), "config.json"), config.Default())
	n := &fakeNetwork{cfg: cfg, outcome: outcome("8.2p1", 3389)}
	h := New(&fakeSource{snap: sampleSnapshot()}, cfg, nil, nil).WithNetwork(n).Handler()
	got := decode[ScanResponse](t, do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader))
	if got.Saved || got.ID != 0 || len(got.Security.Findings) != 1 || got.Security.IntelEnabled {
		t.Errorf("no history/intel: %+v", got)
	}
	if rec := do(t, h, "GET", "/api/scans", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("history unavailable: %d", rec.Code)
	}
}

func TestScanReport(t *testing.T) {
	h, n, _, _ := newSecurityServer(t, false)
	n.outcome = outcome("8.2p1", 22, 3389)
	do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader)
	n.outcome = outcome("8.2p1", 22)
	n.outcome.Report.StartedAt = time.Now().Add(time.Hour)
	do(t, h, "POST", "/api/scan", `{"target": "example.com"}`, jsonHeader)

	rec := do(t, h, "GET", "/api/scans/2/report", "", nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("status %d type %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("csp = %q", csp)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "inline;") || !strings.Contains(cd, "netpulse-report-example.com-") {
		t.Errorf("disposition = %q", cd)
	}
	body := rec.Body.String()
	for _, want := range []string{"Security report: example.com", "CVE-2023-38408", "Changes since the previous scan", "1 port closed", "<h2>Device</h2>"} {
		if !strings.Contains(body, want) {
			t.Errorf("report missing %q", want)
		}
	}
	if rec := do(t, h, "GET", "/api/scans/1/report?download=1", "", nil); !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") {
		t.Error("download=1 should make it an attachment")
	}
	if rec := do(t, h, "GET", "/api/scans/1/report", "", nil); strings.Contains(rec.Body.String(), "Changes since") {
		t.Error("the first scan of a host has nothing to compare with")
	}
}
