package intel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/config"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.4.41", "2.4.41", 0},
		{"2.4.41", "2.4.9", 1},
		{"8.2", "8.2p1", -1},
		{"8.2p1", "8.2p2", -1},
		{"8.2p1", "8.3", -1},
		{"1.3.5e", "1.3.5", 1},
		{"1.3.5b", "1.3.5e", -1},
		{"2022.83", "2020.81", 1},
		{"10.0", "9.9", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

const ssh = "cpe:2.3:a:openbsd:openssh"

func TestAffects(t *testing.T) {
	cases := []struct {
		name    string
		m       CPEMatch
		version string
		want    bool
	}{
		{"range end excluding", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndExcluding: "9.3"}, "8.2p1", true},
		{"range end excluding, fixed version", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndExcluding: "9.3"}, "9.3", false},
		{"range start and end", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionStartIncluding: "8.5", VersionEndExcluding: "9.8"}, "8.2p1", false},
		{"range start and end inside", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionStartIncluding: "8.5", VersionEndExcluding: "9.8"}, "9.6", true},
		{"end including", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndIncluding: "9.6"}, "9.6", true},
		{"exact version any update", CPEMatch{Criteria: ssh + ":8.2:*:*:*:*:*:*:*", Vulnerable: true}, "8.2p1", true},
		{"exact version + update", CPEMatch{Criteria: ssh + ":8.2:p1:*:*:*:*:*:*", Vulnerable: true}, "8.2p1", true},
		{"exact version + other update", CPEMatch{Criteria: ssh + ":8.2:p2:*:*:*:*:*:*", Vulnerable: true}, "8.2p1", false},
		{"8.20 is not 8.2", CPEMatch{Criteria: ssh + ":8.2:*:*:*:*:*:*:*", Vulnerable: true}, "8.20", false},
		{"unbounded every version is too broad", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true}, "8.2p1", false},
		{"other product", CPEMatch{Criteria: "cpe:2.3:a:openbsd:openbsd:*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndExcluding: "99"}, "8.2p1", false},
		{"not vulnerable (running-on rule)", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", VersionEndExcluding: "9.3"}, "8.2p1", false},
		{"unknown version never matches", CPEMatch{Criteria: ssh + ":*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndExcluding: "9.3"}, "", false},
	}
	for _, c := range cases {
		if got := c.m.Affects(ssh, c.version); got != c.want {
			t.Errorf("%s: Affects = %v", c.name, got)
		}
	}
}

// One NVD page with three CVEs: a ranged OpenSSH CVE (v3.1, in KEV per NVD),
// a fixed-version one (v4.0 only), and a rejected record that must be dropped.
const nvdFixture = `{"resultsPerPage":3,"startIndex":0,"totalResults":3,"vulnerabilities":[
 {"cve":{"id":"CVE-2024-6387","published":"2024-07-01T13:15:01.123","lastModified":"2024-09-01T10:00:00.000","vulnStatus":"Analyzed",
  "cisaExploitAdd":"2024-07-05",
  "descriptions":[{"lang":"es","value":"no"},{"lang":"en","value":"A signal handler race condition in sshd."}],
  "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":7.0,"baseSeverity":"HIGH","vectorString":"x"}},{"type":"Primary","cvssData":{"baseScore":8.1,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/AV:N"}}]},
  "weaknesses":[{"description":[{"value":"CWE-364"},{"value":"NVD-CWE-noinfo"}]}],
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionStartIncluding":"8.5","versionEndExcluding":"9.8"}]}]}],
  "references":[{"url":"https://example.org/a"}]}},
 {"cve":{"id":"CVE-2020-15778","published":"2020-07-24T14:15:12.000","lastModified":"2020-08-01T00:00:00.000","vulnStatus":"Analyzed",
  "descriptions":[{"lang":"en","value":"scp allows command injection."}],
  "metrics":{"cvssMetricV40":[{"type":"Primary","cvssData":{"baseScore":6.5,"baseSeverity":"MEDIUM"}}]},
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*","versionEndIncluding":"8.3"},{"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-1999-0001","published":"1999-01-01T00:00:00","lastModified":"1999-01-01T00:00:00","vulnStatus":"Rejected","descriptions":[]}}]}`

func TestParseNVD(t *testing.T) {
	r, cves, err := parseNVD([]byte(nvdFixture))
	if err != nil || r.TotalResults != 3 {
		t.Fatalf("parse: %v %+v", err, r)
	}
	if len(cves) != 2 {
		t.Fatalf("want rejected CVE dropped, got %d", len(cves))
	}
	c := cves[0]
	if c.ID != "CVE-2024-6387" || !c.KEV || c.Severity != "high" || c.Score == nil || *c.Score != 8.1 || c.Vector != "CVSS:3.1/AV:N" {
		t.Errorf("first = %+v", c)
	}
	if c.Description != "A signal handler race condition in sshd." || len(c.CWEs) != 1 || c.CWEs[0] != "CWE-364" {
		t.Errorf("description/cwes = %q %v", c.Description, c.CWEs)
	}
	if c.Published.Year() != 2024 || c.Published.Location() != time.UTC || len(c.Matches) != 1 || c.URL() != "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" {
		t.Errorf("first = %+v", c)
	}
	if cves[1].Severity != "medium" || len(cves[1].Matches) != 1 {
		t.Errorf("v4 metric / non-vulnerable rule: %+v", cves[1])
	}
	// 8.2p1: inside CVE-2020-15778 (<= 8.3), outside CVE-2024-6387 (8.5-9.8).
	got := MatchingCVEs(cves, ssh, "8.2p1")
	if len(got) != 1 || got[0].ID != "CVE-2020-15778" {
		t.Errorf("matching 8.2p1 = %+v", got)
	}
	if got := MatchingCVEs(cves, ssh, "9.6p1"); len(got) != 1 || got[0].ID != "CVE-2024-6387" {
		t.Errorf("matching 9.6p1 = %+v", got)
	}
}

const kevFixture = `{"title":"CISA Catalog","catalogVersion":"2026.12.10","vulnerabilities":[
 {"cveID":"CVE-2024-6387","vendorProject":"OpenBSD","product":"OpenSSH","vulnerabilityName":"OpenSSH Race Condition",
  "dateAdded":"2024-07-05","shortDescription":"Race condition.","requiredAction":"Apply updates.","dueDate":"2024-07-26",
  "knownRansomwareCampaignUse":"Known","notes":"","cwes":["CWE-364"]},
 {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10",
  "shortDescription":"JNDI.","requiredAction":"Apply updates.","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Unknown"}]}`

func TestParseKEV(t *testing.T) {
	got, err := parseKEV([]byte(kevFixture))
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	if !got[0].Ransomware || got[1].Ransomware || got[0].DateAdded.Format("2006-01-02") != "2024-07-05" || got[0].Vendor != "OpenBSD" {
		t.Errorf("kev = %+v", got)
	}
}

const rssFixture = `<?xml version="1.0"?><rss version="2.0"><channel><title>CISA</title>
<item><title>CISA Releases Two ICS Advisories &amp; More</title><link>https://www.cisa.gov/news-events/alerts/2026/12/10/x</link>
<description>&lt;p&gt;CISA released &lt;b&gt;two&lt;/b&gt; advisories.&lt;/p&gt;</description><pubDate>Thu, 10 Dec 2026 12:00:00 EST</pubDate></item>
<item><title>Bad link</title><link>javascript:alert(1)</link></item>
</channel></rss>`

func TestParseRSS(t *testing.T) {
	got, err := parseRSS([]byte(rssFixture))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %+v", err, got)
	}
	a := got[0]
	if a.Title != "CISA Releases Two ICS Advisories & More" || a.Summary != "CISA released two advisories." || a.Published.IsZero() {
		t.Errorf("advisory = %+v", a)
	}
}

func TestClientPagesAndSpacesNVDRequests(t *testing.T) {
	var calls atomic.Int64
	var mu sync.Mutex
	var times []time.Time
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		mu.Lock()
		times = append(times, time.Now())
		keys = append(keys, r.Header.Get("apiKey"))
		mu.Unlock()
		if r.URL.Query().Get("virtualMatchString") != ssh {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		// Two pages of one CVE each.
		id := "CVE-2020-000" + strconv.Itoa(start+1)
		io.WriteString(w, `{"resultsPerPage":1,"startIndex":`+strconv.Itoa(start)+`,"totalResults":2,"vulnerabilities":[{"cve":{"id":"`+id+`","published":"2020-01-01T00:00:00.000","descriptions":[{"lang":"en","value":"x"}]}}]}`)
	}))
	defer srv.Close()
	c := NewClient("secret-key")
	c.NVDURL, c.Gap = srv.URL, 80*time.Millisecond
	cves, err := c.FetchProductCVEs(context.Background(), ssh)
	if err != nil || len(cves) != 2 || calls.Load() != 2 {
		t.Fatalf("cves=%d calls=%d err=%v", len(cves), calls.Load(), err)
	}
	if gap := times[1].Sub(times[0]); gap < 70*time.Millisecond {
		t.Errorf("NVD requests %s apart, want at least the configured gap", gap)
	}
	if keys[0] != "secret-key" {
		t.Error("the API key must be sent as the apiKey header")
	}
}

func TestClientReportsRateLimiting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer srv.Close()
	c := NewClient("")
	c.NVDURL, c.Gap = srv.URL, time.Millisecond
	if _, err := c.FetchRecentCVEs(context.Background(), time.Now().Add(-time.Hour), time.Now()); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
}

func TestRecentCVEsSplitIntoAPIWindows(t *testing.T) {
	var windows []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		windows = append(windows, r.URL.Query().Get("pubStartDate")+".."+r.URL.Query().Get("pubEndDate"))
		io.WriteString(w, `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`)
	}))
	defer srv.Close()
	c := NewClient("")
	c.NVDURL, c.Gap = srv.URL, time.Millisecond
	to := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := c.FetchRecentCVEs(context.Background(), to.AddDate(0, 0, -200), to); err != nil {
		t.Fatal(err)
	}
	if len(windows) != 2 || !strings.HasSuffix(windows[1], "2026-12-01T00:00:00.000Z") {
		t.Errorf("windows = %v", windows)
	}
}

// fakeFetcher serves fixtures and counts calls.
type fakeFetcher struct {
	mu       sync.Mutex
	products []string
	failKEV  bool
}

func (f *fakeFetcher) FetchKEV(context.Context) ([]KEV, error) {
	if f.failKEV {
		return nil, errors.New("cisa.gov answered HTTP 500")
	}
	return parseKEV([]byte(kevFixture))
}
func (f *fakeFetcher) FetchRecentCVEs(context.Context, time.Time, time.Time) ([]CVE, error) {
	_, c, err := parseNVD([]byte(nvdFixture))
	return c, err
}
func (f *fakeFetcher) FetchProductCVEs(_ context.Context, cpe string) ([]CVE, error) {
	f.mu.Lock()
	f.products = append(f.products, cpe)
	f.mu.Unlock()
	_, c, err := parseNVD([]byte(nvdFixture))
	return c, err
}
func (f *fakeFetcher) FetchAdvisories(context.Context) ([]Advisory, error) {
	return parseRSS([]byte(rssFixture))
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newSvc(enabled bool, f *fakeFetcher) (*Service, *memStore) {
	c := config.Default()
	c.Intel.Enabled = enabled
	st := newMem()
	now := time.Date(2024, 7, 20, 0, 0, 0, 0, time.UTC)
	return New(Options{Config: config.NewStore("", c), Store: st, Fetcher: f, Logger: quiet, Now: func() time.Time { return now }}), st
}

func TestSyncFetchesAllSourcesOnceWhenEnabled(t *testing.T) {
	svc, st := newSvc(true, &fakeFetcher{})
	svc.syncDue(context.Background())
	if len(st.kev) != 2 || len(st.cves) != 2 || len(st.adv) != 1 {
		t.Fatalf("kev=%d cves=%d adv=%d", len(st.kev), len(st.cves), len(st.adv))
	}
	for _, s := range svc.Status().Sources {
		if s.LastSuccess == nil || s.Error != "" {
			t.Errorf("source %+v", s)
		}
	}
	if svc.due(SourceKEV) {
		t.Error("a fresh source must not be due again")
	}
	svc.SyncNow()
	if !svc.due(SourceKEV) {
		t.Error("SyncNow should make every source due")
	}
}

func TestFailedSourceKeepsLastSuccessAndBacksOff(t *testing.T) {
	f := &fakeFetcher{}
	svc, _ := newSvc(true, f)
	svc.syncDue(context.Background())
	ok := svc.Status().Sources[0].LastSuccess
	f.failKEV = true
	svc.SyncNow()
	svc.syncDue(context.Background())
	kev := svc.Status().Sources[0]
	if kev.Error == "" || kev.LastSuccess == nil || !kev.LastSuccess.Equal(*ok) || kev.Items != 2 {
		t.Errorf("after failure: %+v", kev)
	}
	if svc.due(SourceKEV) {
		t.Error("a source that just failed should wait before retrying")
	}
}

func TestDisabledRequestsNothing(t *testing.T) {
	f := &fakeFetcher{}
	svc, _ := newSvc(false, f)
	if n := svc.Request(context.Background(), []string{ssh}); n != 0 || svc.Enabled() {
		t.Fatalf("pending = %d", n)
	}
}

func TestProductLookupQueueAndCache(t *testing.T) {
	f := &fakeFetcher{}
	svc, _ := newSvc(true, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, looked, _ := svc.ProductCVEs(ctx, ssh); looked {
		t.Fatal("nothing looked up yet")
	}
	if n := svc.Request(ctx, []string{ssh, ssh}); n != 1 {
		t.Fatalf("pending = %d, want the duplicate folded", n)
	}
	go svc.lookupWorker(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for svc.Pending(ssh) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cves, looked, err := svc.ProductCVEs(ctx, ssh)
	if err != nil || !looked || len(cves) != 2 {
		t.Fatalf("cves=%d looked=%v err=%v", len(cves), looked, err)
	}
	if n := svc.Request(ctx, []string{ssh}); n != 0 || len(f.products) != 1 {
		t.Errorf("a fresh lookup must not be repeated: pending=%d calls=%d", n, len(f.products))
	}
}

func TestSummary(t *testing.T) {
	svc, _ := newSvc(true, &fakeFetcher{})
	svc.syncDue(context.Background())
	sum, err := svc.Summary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// "Now" is 2024-07-20 with 30 days kept: only CVE-2024-6387 is recent.
	if sum.Total != 1 || sum.CriticalKEV != 1 || len(sum.BySeverity) != 1 || sum.BySeverity[0].Key != "high" {
		t.Errorf("summary = %+v", sum)
	}
	if sum.KEVTotal != 2 || sum.KEVAdded != 1 || sum.KEVRansom != 1 || sum.TopCWEs[0].Key != "CWE-364" {
		t.Errorf("kev part = %+v", sum)
	}
	if len(sum.ByWeek) != 1 || sum.ByWeek[0].Key != "2024-07-01" {
		t.Errorf("weeks = %+v", sum.ByWeek)
	}
}
