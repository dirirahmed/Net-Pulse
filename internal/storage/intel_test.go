package storage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/intel"
	"github.com/dirirahmed/Net-Pulse/internal/models"
)

func TestScansAreScopedToTheirOwner(t *testing.T) {
	s, ctx := open(t), context.Background()
	mine, err := s.SaveScan(ctx, models.ScanRecord{ScanSummary: models.ScanSummary{Time: base, Target: "example.com", Host: "example.com", OpenPorts: 2}, Data: []byte(`{"x":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	theirs, _ := s.SaveScan(ctx, models.ScanRecord{ScanSummary: models.ScanSummary{Time: base.Add(time.Minute), Target: "b", Host: "b"}, Owner: "visitor", Data: []byte(`{}`)})

	list, err := s.ListScans(ctx, "", 50)
	if err != nil || len(list) != 1 || list[0].ID != mine || list[0].OpenPorts != 2 {
		t.Fatalf("list = %+v %v", list, err)
	}
	if _, err := s.GetScan(ctx, theirs, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("another owner's scan: %v", err)
	}
	got, err := s.GetScan(ctx, mine, "")
	if err != nil || string(got.Data) != `{"x":1}` || !got.Time.Equal(base) {
		t.Errorf("get = %+v %v", got, err)
	}
	if err := s.UpdateScanFindings(ctx, mine, 3, "critical"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ListScans(ctx, "", 50); l[0].Findings != 3 || l[0].Worst != "critical" {
		t.Errorf("after update: %+v", l[0])
	}
	if err := s.DeleteScan(ctx, theirs, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting another owner's scan: %v", err)
	}
	if err := s.DeleteScan(ctx, mine, ""); err != nil {
		t.Errorf("delete: %v", err)
	}
}

func TestIntelRoundTrip(t *testing.T) {
	s, ctx := open(t), context.Background()
	score := 8.1
	cves := []intel.CVE{
		{ID: "CVE-2024-6387", Published: base, Severity: "high", Score: &score, KEV: true, Description: "Race in sshd 100%_safe", CWEs: []string{"CWE-364"},
			Matches: []intel.CPEMatch{{Criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", Vulnerable: true, VersionEndExcluding: "9.8"}}},
		{ID: "CVE-2001-0001", Published: base.AddDate(-20, 0, 0), Severity: "medium", Description: "old"},
		{ID: "CVE-2001-0002", Published: base.AddDate(-20, 0, 0), Severity: "low", Description: "old, unreferenced"},
	}
	if err := s.UpsertCVEs(ctx, cves); err != nil {
		t.Fatal(err)
	}
	got, total, err := s.QueryCVEs(ctx, intel.CVEQuery{Since: base.Add(-time.Hour), Severity: []string{"high", "critical"}, CWE: "CWE-364", KEVOnly: true})
	if err != nil || total != 1 || len(got) != 1 || got[0].Score == nil || *got[0].Score != 8.1 || len(got[0].Matches) != 1 {
		t.Fatalf("query = %+v total %d %v", got, total, err)
	}
	if _, n, _ := s.QueryCVEs(ctx, intel.CVEQuery{Text: "100%_safe"}); n != 1 {
		t.Errorf("literal %% and _ search found %d", n)
	}
	if _, n, _ := s.QueryCVEs(ctx, intel.CVEQuery{Text: "100x_safe"}); n != 0 {
		t.Errorf("%% must not act as a wildcard: found %d", n)
	}

	if err := s.SaveProductCVEs(ctx, "cpe:2.3:a:x:y", base, []string{"CVE-2001-0001", "CVE-2001-0001"}); err != nil {
		t.Fatal(err)
	}
	ids, at, ok, err := s.ProductCVEs(ctx, "cpe:2.3:a:x:y")
	if err != nil || !ok || len(ids) != 1 || !at.Equal(base) {
		t.Fatalf("product = %v %v %v %v", ids, at, ok, err)
	}
	if _, _, ok, _ := s.ProductCVEs(ctx, "cpe:2.3:a:none:none"); ok {
		t.Error("unknown product reported as looked up")
	}
	n, err := s.PruneCVEs(ctx, base.AddDate(-1, 0, 0))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d %v (want only the unreferenced old CVE)", n, err)
	}
	if left, _ := s.CVEsByID(ctx, []string{"CVE-2001-0001", "CVE-2001-0002"}); len(left) != 1 || left[0].ID != "CVE-2001-0001" {
		t.Errorf("after prune: %+v", left)
	}

	kev := []intel.KEV{
		{CVE: "CVE-2024-6387", Vendor: "OpenBSD", Product: "OpenSSH", DateAdded: base, Ransomware: true},
		{CVE: "CVE-2021-44228", Vendor: "Apache", Product: "Log4j2", DateAdded: base.AddDate(-3, 0, 0)},
	}
	if err := s.ReplaceKEV(ctx, kev); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKEV(ctx, kev[:1]); err != nil {
		t.Fatal(err)
	}
	m, _ := s.KEVMap(ctx)
	if len(m) != 1 || !m["CVE-2024-6387"].Ransomware {
		t.Errorf("replace should drop entries no longer in the catalog: %+v", m)
	}
	if list, total, _ := s.QueryKEV(ctx, intel.KEVQuery{Text: "openssh", RansomwareOnly: true}); total != 1 || len(list) != 1 {
		t.Errorf("kev query = %+v", list)
	}

	if err := s.ReplaceAdvisories(ctx, []intel.Advisory{{Title: "a", Link: "https://a", Published: base}, {Title: "b", Link: "https://b", Published: base.Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if adv, _ := s.ListAdvisories(ctx, 10); len(adv) != 2 || adv[0].Title != "b" {
		t.Errorf("advisories = %+v", adv)
	}
	now := base
	if err := s.SaveSourceStatus(ctx, intel.SourceStatus{Source: "kev", LastSuccess: &now, Items: 1}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SourceStatuses(ctx); len(st) != 1 || st[0].Items != 1 || !st[0].LastSuccess.Equal(base) {
		t.Errorf("status = %+v", st)
	}
}
