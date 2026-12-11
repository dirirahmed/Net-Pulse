// Package report renders a scan as a standalone HTML security report: one
// file with inline styles and no scripts, readable offline and printable to
// PDF from any browser. html/template escapes every value, which matters
// here because banners, headers and CVE text come from untrusted sources.
package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/analyzer"
	"github.com/dirirahmed/Net-Pulse/internal/models"
	"github.com/dirirahmed/Net-Pulse/internal/result"
	"github.com/dirirahmed/Net-Pulse/internal/security"
)

//go:embed report.html.tmpl
var source string

// System is the device context at report time; nil when unavailable.
type System struct {
	Host    models.HostInfo
	Uptime  time.Duration
	Health  analyzer.HealthReport
	CPU     models.CPUStats
	Memory  models.MemoryStats
	GPU     models.GPUReport
	Disks   []models.DiskStats
	Alerts  []models.Alert
	Summary string // performance analysis summary
}

// Data is everything a report shows.
type Data struct {
	Generated time.Time
	Version   string
	Demo      bool
	Scan      models.ScanSummary
	Report    result.Report
	Security  security.Report
	System    *System
	// Previous is the last earlier scan of the same host, with the diff.
	Previous *models.ScanSummary
	Diff     *security.Diff
}

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"date":  func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"day":   func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"ms":    func(d result.Duration) string { return fmt.Sprintf("%.0f ms", d.Millis()) },
	"pct":   func(v float64) string { return fmt.Sprintf("%.0f%%", v) },
	"bytes": humanBytes,
	"score": func(v *float64) string {
		if v == nil {
			return "—"
		}
		return fmt.Sprintf("%.1f", *v)
	},
	"tier":   tierLabel,
	"upper":  strings.ToUpper,
	"join":   strings.Join,
	"dur":    func(d time.Duration) string { return d.Round(time.Minute).String() },
	"sevkey": func() []string { return []string{"critical", "high", "medium", "low", "info"} },
	"get":    func(m map[string]int, k string) int { return m[k] },
	"ports": func(r *result.PortScanResult) []int {
		var out []int
		for _, p := range r.OpenPorts() {
			out = append(out, p.Port)
		}
		return out
	},
	"pfloat": func(v *float64) string {
		if v == nil {
			return "—"
		}
		return fmt.Sprintf("%.0f%%", *v)
	},
}).Parse(source))

// Render writes the report.
func Render(d Data) ([]byte, error) {
	var b bytes.Buffer
	if err := tmpl.Execute(&b, d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Filename is a safe download name such as netpulse-report-example.com-2026-12-11.html.
func Filename(d Data) string {
	host := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, d.Scan.Host)
	if host == "" {
		host = "scan"
	}
	return fmt.Sprintf("netpulse-report-%s-%s.html", host, d.Scan.Time.UTC().Format("2006-01-02"))
}

func tierLabel(t security.Tier) string {
	switch t {
	case security.TierKnownExploited:
		return "Known exploited"
	case security.TierVersionMatch:
		return "Version match"
	case security.TierConfiguration:
		return "Configuration"
	}
	return "Exposure"
}

func humanBytes(v uint64) string {
	const unit = 1024
	if v < unit {
		return fmt.Sprintf("%d B", v)
	}
	div, exp := uint64(unit), 0
	for n := v / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(v)/float64(div), "KMGTPE"[exp])
}
