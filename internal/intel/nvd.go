package intel

import (
	"encoding/json"
	"strings"
	"time"
)

// nvdResponse is the subset of the NVD CVE API 2.0 response used here.
type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID             string `json:"id"`
	Published      string `json:"published"`
	LastModified   string `json:"lastModified"`
	VulnStatus     string `json:"vulnStatus"`
	CisaExploitAdd string `json:"cisaExploitAdd"`
	Descriptions   []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []CPEMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type nvdMetric struct {
	Type     string `json:"type"` // Primary or Secondary
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // v2 keeps it here
}

const maxReferences = 5

func parseNVD(data []byte) (nvdResponse, []CVE, error) {
	var r nvdResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return r, nil, err
	}
	out := make([]CVE, 0, len(r.Vulnerabilities))
	for _, v := range r.Vulnerabilities {
		c := v.CVE
		if c.ID == "" || strings.EqualFold(c.VulnStatus, "Rejected") {
			continue
		}
		cve := CVE{ID: c.ID, Published: nvdTime(c.Published), Modified: nvdTime(c.LastModified), KEV: c.CisaExploitAdd != ""}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				cve.Description = d.Value
				break
			}
		}
		for _, set := range [][]nvdMetric{c.Metrics.V40, c.Metrics.V31, c.Metrics.V30, c.Metrics.V2} {
			if m, ok := pickMetric(set); ok {
				score := m.CVSSData.BaseScore
				cve.Score, cve.Vector = &score, m.CVSSData.VectorString
				cve.Severity = lower(m.CVSSData.BaseSeverity)
				if cve.Severity == "" {
					cve.Severity = lower(m.BaseSeverity)
				}
				break
			}
		}
		seen := map[string]bool{}
		for _, w := range c.Weaknesses {
			for _, d := range w.Description {
				if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
					seen[d.Value] = true
					cve.CWEs = append(cve.CWEs, d.Value)
				}
			}
		}
		for _, cfg := range c.Configurations {
			for _, n := range cfg.Nodes {
				for _, m := range n.CPEMatch {
					if m.Vulnerable {
						cve.Matches = append(cve.Matches, m)
					}
				}
			}
		}
		for i, ref := range c.References {
			if i == maxReferences {
				break
			}
			cve.References = append(cve.References, ref.URL)
		}
		out = append(out, cve)
	}
	return r, out, nil
}

// pickMetric prefers the NVD's own (Primary) score.
func pickMetric(set []nvdMetric) (nvdMetric, bool) {
	for _, m := range set {
		if m.Type == "Primary" {
			return m, true
		}
	}
	if len(set) > 0 {
		return set[0], true
	}
	return nvdMetric{}, false
}

// nvdTime parses NVD timestamps, which carry no zone and are UTC.
func nvdTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.000", "2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// kevCatalog is CISA's KEV JSON feed.
type kevCatalog struct {
	Vulnerabilities []struct {
		CVEID             string   `json:"cveID"`
		VendorProject     string   `json:"vendorProject"`
		Product           string   `json:"product"`
		VulnerabilityName string   `json:"vulnerabilityName"`
		DateAdded         string   `json:"dateAdded"`
		ShortDescription  string   `json:"shortDescription"`
		RequiredAction    string   `json:"requiredAction"`
		DueDate           string   `json:"dueDate"`
		Ransomware        string   `json:"knownRansomwareCampaignUse"`
		CWEs              []string `json:"cwes"`
	} `json:"vulnerabilities"`
}

func parseKEV(data []byte) ([]KEV, error) {
	var cat kevCatalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, err
	}
	day := func(s string) time.Time { t, _ := time.Parse("2006-01-02", s); return t }
	out := make([]KEV, 0, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if v.CVEID == "" {
			continue
		}
		out = append(out, KEV{
			CVE: v.CVEID, Vendor: v.VendorProject, Product: v.Product, Name: v.VulnerabilityName,
			Description: v.ShortDescription, Action: v.RequiredAction, DateAdded: day(v.DateAdded), DueDate: day(v.DueDate),
			Ransomware: strings.EqualFold(v.Ransomware, "Known"), CWEs: v.CWEs,
		})
	}
	return out, nil
}
