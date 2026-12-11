package security

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/result"
)

// Snapshot is one scan as Compare sees it.
type Snapshot struct {
	Report   result.Report
	Services []fingerprint.Service
	Security Report
}

// ServiceChange is a service whose announced software changed.
type ServiceChange struct {
	Port   int    `json:"port"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// FindingChange is a finding present in both scans whose severity or CVE
// count changed.
type FindingChange struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Diff is what changed from one scan to another.
type Diff struct {
	SameHost         bool            `json:"sameHost"`
	OpenedPorts      []int           `json:"openedPorts"`
	ClosedPorts      []int           `json:"closedPorts"`
	ServiceChanges   []ServiceChange `json:"serviceChanges"`
	NewFindings      []Finding       `json:"newFindings"`
	ResolvedFindings []Finding       `json:"resolvedFindings"`
	ChangedFindings  []FindingChange `json:"changedFindings"`
	Other            []string        `json:"other"`
	Summary          string          `json:"summary"`
}

// Compare describes the change from a (older) to b (newer).
func Compare(a, b Snapshot) Diff {
	d := Diff{
		SameHost: strings.EqualFold(a.Report.Target.Host, b.Report.Target.Host), OpenedPorts: []int{}, ClosedPorts: []int{},
		ServiceChanges: []ServiceChange{}, NewFindings: []Finding{}, ResolvedFindings: []Finding{}, ChangedFindings: []FindingChange{}, Other: []string{},
	}

	if a.Report.Ports != nil && b.Report.Ports != nil {
		before, after := openSet(a.Report), openSet(b.Report)
		scannedBoth := scannedSet(a.Report)
		for p := range after {
			if !before[p] && scannedBoth[p] {
				d.OpenedPorts = append(d.OpenedPorts, p)
			}
		}
		scannedLater := scannedSet(b.Report)
		for p := range before {
			if !after[p] && scannedLater[p] {
				d.ClosedPorts = append(d.ClosedPorts, p)
			}
		}
		sort.Ints(d.OpenedPorts)
		sort.Ints(d.ClosedPorts)
	} else {
		d.Other = append(d.Other, "One of the scans did not include a port scan, so open ports were not compared.")
	}

	svcA := map[string]fingerprint.Service{}
	for _, s := range a.Services {
		svcA[s.Key()] = s
	}
	for _, s := range b.Services {
		if old, ok := svcA[s.Key()]; ok && (old.Product != s.Product || old.Version != s.Version) {
			d.ServiceChanges = append(d.ServiceChanges, ServiceChange{Port: s.Port, Before: old.Label(), After: s.Label()})
		}
	}
	sort.Slice(d.ServiceChanges, func(i, j int) bool { return d.ServiceChanges[i].Port < d.ServiceChanges[j].Port })

	fa := map[string]Finding{}
	for _, f := range a.Security.Findings {
		fa[f.ID] = f
	}
	fb := map[string]Finding{}
	for _, f := range b.Security.Findings {
		fb[f.ID] = f
		old, ok := fa[f.ID]
		switch {
		case !ok:
			d.NewFindings = append(d.NewFindings, f)
		case old.Severity != f.Severity || cveCount(old) != cveCount(f):
			d.ChangedFindings = append(d.ChangedFindings, FindingChange{ID: f.ID, Title: f.Title, Before: findingState(old), After: findingState(f)})
		}
	}
	for _, f := range a.Security.Findings {
		if _, ok := fb[f.ID]; !ok {
			d.ResolvedFindings = append(d.ResolvedFindings, f)
		}
	}

	if ta, tb := a.Report.TLS, b.Report.TLS; ta != nil && tb != nil {
		if ta.Version != tb.Version && ta.Version != "" && tb.Version != "" {
			d.Other = append(d.Other, fmt.Sprintf("TLS version changed from %s to %s.", ta.Version, tb.Version))
		}
		if len(ta.Certificates) > 0 && len(tb.Certificates) > 0 && !ta.Certificates[0].NotAfter.Equal(tb.Certificates[0].NotAfter) {
			d.Other = append(d.Other, fmt.Sprintf("The certificate changed: valid until %s, previously %s.",
				tb.Certificates[0].NotAfter.Format("2006-01-02"), ta.Certificates[0].NotAfter.Format("2006-01-02")))
		}
	}
	if ha, hb := a.Report.HTTP, b.Report.HTTP; ha != nil && hb != nil && ha.StatusCode != hb.StatusCode && ha.StatusCode != 0 && hb.StatusCode != 0 {
		d.Other = append(d.Other, fmt.Sprintf("HTTP status changed from %d to %d.", ha.StatusCode, hb.StatusCode))
	}
	if !d.SameHost {
		d.Other = append(d.Other, fmt.Sprintf("These scans are of different hosts (%s and %s), so differences are expected.", a.Report.Target.Host, b.Report.Target.Host))
	}
	d.Summary = summarize(d)
	return d
}

func openSet(r result.Report) map[int]bool {
	m := map[int]bool{}
	for _, p := range r.Ports.OpenPorts() {
		m[p.Port] = true
	}
	return m
}

// scannedSet is every port a scan probed, so a port missing from a smaller
// scan is not reported as closed.
func scannedSet(r result.Report) map[int]bool {
	m := map[int]bool{}
	if r.Ports != nil {
		for _, p := range r.Ports.Results {
			m[p.Port] = true
		}
	}
	return m
}

func cveCount(f Finding) int { return len(f.CVEs) + f.MoreCVEs }

func findingState(f Finding) string {
	if n := cveCount(f); n > 0 {
		return fmt.Sprintf("%s, %d CVE%s", f.Severity, n, plural(n))
	}
	return f.Severity
}

func summarize(d Diff) string {
	var parts []string
	add := func(n int, one, many string) {
		switch {
		case n == 1:
			parts = append(parts, one)
		case n > 1:
			parts = append(parts, fmt.Sprintf(many, n))
		}
	}
	add(len(d.OpenedPorts), "1 newly open port", "%d newly open ports")
	add(len(d.ClosedPorts), "1 port closed", "%d ports closed")
	add(len(d.ServiceChanges), "1 service changed version", "%d services changed version")
	add(len(d.NewFindings), "1 new finding", "%d new findings")
	add(len(d.ResolvedFindings), "1 finding resolved", "%d findings resolved")
	add(len(d.ChangedFindings), "1 finding changed", "%d findings changed")
	if len(parts) == 0 {
		return "No security-relevant changes between these scans."
	}
	return strings.Join(parts, ", ") + "."
}
