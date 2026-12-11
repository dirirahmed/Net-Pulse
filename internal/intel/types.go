// Package intel keeps a local copy of public vulnerability intelligence:
// CISA's Known Exploited Vulnerabilities catalog, recently published CVEs
// from the NIST National Vulnerability Database, CISA's advisories feed, and
// the CVEs recorded for products that scans have identified.
//
// Everything is fetched in the background on a schedule and stored in
// SQLite, so pages and scans read local data and never wait on, or hammer,
// the public APIs. Fetching is opt-in: it is the agent's only outbound
// traffic besides monitored targets and Ask Pulse.
package intel

import (
	"context"
	"strings"
	"time"
)

// CVE is one vulnerability record from the NVD.
type CVE struct {
	ID          string     `json:"id"`
	Published   time.Time  `json:"published"`
	Modified    time.Time  `json:"modified"`
	Severity    string     `json:"severity"` // critical, high, medium, low, none or ""
	Score       *float64   `json:"score"`
	Vector      string     `json:"vector,omitempty"`
	Description string     `json:"description"`
	CWEs        []string   `json:"cwes,omitempty"`
	KEV         bool       `json:"kev"` // in CISA's KEV catalog per the NVD record
	References  []string   `json:"references,omitempty"`
	Matches     []CPEMatch `json:"matches,omitempty"`
}

// CPEMatch is one applicability rule: which product versions are affected.
type CPEMatch struct {
	Criteria              string `json:"criteria"`
	Vulnerable            bool   `json:"vulnerable"`
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
}

// URL is the CVE's NVD page.
func (c CVE) URL() string { return "https://nvd.nist.gov/vuln/detail/" + c.ID }

// KEV is one entry of CISA's Known Exploited Vulnerabilities catalog.
type KEV struct {
	CVE         string    `json:"cve"`
	Vendor      string    `json:"vendor"`
	Product     string    `json:"product"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Action      string    `json:"action"`
	DateAdded   time.Time `json:"dateAdded"`
	DueDate     time.Time `json:"dueDate"`
	Ransomware  bool      `json:"ransomware"`
	CWEs        []string  `json:"cwes,omitempty"`
}

// Advisory is one item of CISA's advisories feed.
type Advisory struct {
	Title     string    `json:"title"`
	Link      string    `json:"link"`
	Summary   string    `json:"summary"`
	Published time.Time `json:"published"`
}

// Source names, also the keys of SourceStatus.
const (
	SourceKEV        = "kev"
	SourceNVD        = "nvd"
	SourceAdvisories = "advisories"
)

// SourceStatus records the last sync of one source.
type SourceStatus struct {
	Source      string     `json:"source"`
	LastAttempt *time.Time `json:"lastAttempt"`
	LastSuccess *time.Time `json:"lastSuccess"`
	Error       string     `json:"error,omitempty"`
	Items       int        `json:"items"`
}

// CVEQuery filters the local CVE copy. Zero values mean "any".
type CVEQuery struct {
	Since    time.Time
	Severity []string // lowercase
	Text     string   // matched against id and description
	CWE      string   // e.g. "CWE-79"
	KEVOnly  bool
	Limit    int
	Offset   int
}

// KEVQuery filters the KEV catalog.
type KEVQuery struct {
	Since          time.Time
	Text           string // vendor, product, name or CVE id
	RansomwareOnly bool
	Limit          int
	Offset         int
}

// Store persists intel; storage.Store implements it.
type Store interface {
	ReplaceKEV(ctx context.Context, entries []KEV) error
	KEVMap(ctx context.Context) (map[string]KEV, error)
	QueryKEV(ctx context.Context, q KEVQuery) ([]KEV, int, error)

	UpsertCVEs(ctx context.Context, cves []CVE) error
	CVEsByID(ctx context.Context, ids []string) ([]CVE, error)
	QueryCVEs(ctx context.Context, q CVEQuery) ([]CVE, int, error)
	PruneCVEs(ctx context.Context, publishedBefore time.Time) (int64, error)

	SaveProductCVEs(ctx context.Context, cpe string, at time.Time, ids []string) error
	ProductCVEs(ctx context.Context, cpe string) (ids []string, fetchedAt time.Time, ok bool, err error)

	ReplaceAdvisories(ctx context.Context, items []Advisory) error
	ListAdvisories(ctx context.Context, limit int) ([]Advisory, error)

	SaveSourceStatus(ctx context.Context, s SourceStatus) error
	SourceStatuses(ctx context.Context) ([]SourceStatus, error)
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
