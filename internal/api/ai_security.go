package api

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/ai"
	"github.com/dirirahmed/Net-Pulse/internal/result"
)

const (
	scansForAI       = 3
	findingsPerScan  = 12
	cvesPerFindingAI = 5
)

// securityForAI summarises the latest saved scans for Ask Pulse. Each scan is
// re-analysed so the model sees the same findings, with the same current
// CVE data, as the Security page. Hosts become "Host A", "Host B"… and only
// generic text reaches the model: no addresses, URLs, banners or evidence.
func (s *Server) securityForAI(ctx context.Context, own string) *ai.SecurityInfo {
	if s.scans == nil {
		return nil
	}
	info := &ai.SecurityInfo{RecentScans: []ai.ScanInfo{}}
	if s.intel != nil && s.intel.Available() {
		st := s.intel.Status()
		info.IntelEnabled = st.Enabled
		for _, src := range st.Sources {
			if src.Source == "nvd" {
				info.IntelLastSync = src.LastSuccess
			}
		}
	}
	list, err := s.scans.ListScans(ctx, own, scansForAI)
	if err != nil {
		s.log.Warn("scan history unavailable for Ask Pulse", "err", err)
		return info
	}
	hosts := map[string]string{}
	now := time.Now()
	for _, sum := range list {
		rec, err := s.scans.GetScan(ctx, sum.ID, own)
		if err != nil {
			continue
		}
		var data storedScan
		if json.Unmarshal(rec.Data, &data) != nil {
			continue
		}
		label, ok := hosts[rec.Host]
		if !ok {
			label = fmt.Sprintf("Host %c", 'A'+len(hosts)%26)
			hosts[rec.Host] = label
		}
		info.RecentScans = append(info.RecentScans, s.scanForAI(ctx, rec.ID, rec.Time, label, data, now))
	}
	return info
}

func (s *Server) scanForAI(ctx context.Context, id int64, at time.Time, label string, data storedScan, now time.Time) ai.ScanInfo {
	rep := data.Report
	sec := s.analyze(ctx, rep, data.Services)
	out := ai.ScanInfo{
		ScanID: id, Host: label, ScannedAt: at.UTC(), AgeHours: float64(int(now.Sub(at).Hours()*10)) / 10,
		OpenPorts: []int{}, Services: []ai.ServiceInfo{}, Findings: []ai.FindingInfo{}, Notes: sec.Notes,
		PendingCVELookups: sec.PendingLookups, FindingsByTier: map[string]int{},
		TLSChecked:  rep.TLS != nil && rep.TLS.Status != result.StatusSkipped,
		HTTPChecked: rep.HTTP != nil && rep.HTTP.Status != result.StatusSkipped,
	}
	if out.Notes == nil {
		out.Notes = []string{}
	}
	if rep.Ports != nil {
		out.PortsScanned = rep.Ports.Scanned
		if out.PortsScanned == 0 {
			out.PortsScanned = len(rep.Ports.Results)
		}
		for _, p := range rep.Ports.OpenPorts() {
			out.OpenPorts = append(out.OpenPorts, p.Port)
		}
	}
	for _, sv := range sec.Services {
		name := sv.Name
		if name == "" {
			name = sv.Protocol + " (not identified)"
		}
		out.Services = append(out.Services, ai.ServiceInfo{Port: sv.Port, Software: name, Version: sv.Version, Confidence: sv.Confidence})
	}
	for tier, n := range sec.ByTier {
		out.FindingsByTier[string(tier)] = n
	}
	for i, f := range sec.Findings {
		if i == findingsPerScan {
			out.MoreFindings = len(sec.Findings) - i
			break
		}
		fi := ai.FindingInfo{Tier: string(f.Tier), Severity: f.Severity, Title: f.Title, Port: f.Port,
			Explanation: f.Explanation, Remediation: f.Remediation, MoreCVEs: f.MoreCVEs}
		for j, c := range f.CVEs {
			if j == cvesPerFindingAI {
				fi.MoreCVEs += len(f.CVEs) - j
				break
			}
			fi.CVEs = append(fi.CVEs, ai.CVEInfo{ID: c.ID, Severity: c.Severity, CVSS: c.Score, KnownExploited: c.KEV, Ransomware: c.Ransomware, Summary: c.Summary})
		}
		out.Findings = append(out.Findings, fi)
	}
	return out
}
