package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Public feed locations. Overridable for tests.
const (
	DefaultKEVURL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultNVDURL        = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultAdvisoriesURL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
	// EnvNVDKey optionally raises the NVD rate limit. Read from the
	// environment only; never stored in config or logged.
	EnvNVDKey = "NVD_API_KEY"
)

const (
	nvdPageSize    = 2000
	nvdMaxWindow   = 120 * 24 * time.Hour // the API's longest date range
	maxFeedBytes   = 64 << 20
	requestTimeout = 60 * time.Second
	userAgent      = "net-pulse (+https://github.com/dirirahmed/Net-Pulse)"
)

// Client fetches the public feeds. NVD requests are spaced to stay inside
// the published rate limits (5 per 30 s without a key, 50 with one).
type Client struct {
	HTTP          *http.Client
	NVDKey        string
	KEVURL        string
	NVDURL        string
	AdvisoriesURL string

	mu      sync.Mutex
	lastNVD time.Time
	// Gap overrides the spacing between NVD requests (tests).
	Gap time.Duration
}

func NewClient(nvdKey string) *Client {
	return &Client{
		HTTP:   &http.Client{Timeout: requestTimeout},
		NVDKey: nvdKey, KEVURL: DefaultKEVURL, NVDURL: DefaultNVDURL, AdvisoriesURL: DefaultAdvisoriesURL,
	}
}

func (c *Client) gap() time.Duration {
	switch {
	case c.Gap > 0:
		return c.Gap
	case c.NVDKey != "":
		return time.Second
	}
	return 6 * time.Second // the NVD's own advice without a key
}

// waitNVD blocks until the next NVD request is allowed.
func (c *Client) waitNVD(ctx context.Context) error {
	c.mu.Lock()
	next := c.lastNVD.Add(c.gap())
	now := time.Now()
	if next.Before(now) {
		next = now
	}
	c.lastNVD = next
	c.mu.Unlock()
	select {
	case <-time.After(time.Until(next)):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ErrRateLimited is returned when the NVD refuses a request for rate reasons.
var ErrRateLimited = errors.New("the NVD rate-limited this request; it will be retried later")

func (c *Client) get(ctx context.Context, u string, nvd bool) ([]byte, error) {
	if nvd {
		if err := c.waitNVD(ctx); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if nvd && c.NVDKey != "" {
		req.Header.Set("apiKey", c.NVDKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if nvd && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
		return nil, ErrRateLimited
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered HTTP %d", req.URL.Host, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFeedBytes {
		return nil, fmt.Errorf("%s response is larger than %d MB", req.URL.Host, maxFeedBytes>>20)
	}
	return body, nil
}

func (c *Client) FetchKEV(ctx context.Context) ([]KEV, error) {
	body, err := c.get(ctx, c.KEVURL, false)
	if err != nil {
		return nil, err
	}
	return parseKEV(body)
}

func (c *Client) FetchAdvisories(ctx context.Context) ([]Advisory, error) {
	body, err := c.get(ctx, c.AdvisoriesURL, false)
	if err != nil {
		return nil, err
	}
	return parseRSS(body)
}

// FetchRecentCVEs returns CVEs published between from and to, paging and
// splitting the range into the API's 120-day windows.
func (c *Client) FetchRecentCVEs(ctx context.Context, from, to time.Time) ([]CVE, error) {
	var all []CVE
	for start := from; start.Before(to); start = start.Add(nvdMaxWindow) {
		end := start.Add(nvdMaxWindow)
		if end.After(to) {
			end = to
		}
		q := url.Values{}
		q.Set("pubStartDate", start.UTC().Format("2006-01-02T15:04:05.000Z"))
		q.Set("pubEndDate", end.UTC().Format("2006-01-02T15:04:05.000Z"))
		got, err := c.pages(ctx, q)
		if err != nil {
			return all, err
		}
		all = append(all, got...)
	}
	return all, nil
}

// FetchProductCVEs returns every CVE whose applicability names the product
// ("cpe:2.3:a:vendor:product"), across all versions. Version matching is
// then done locally (see match.go).
func (c *Client) FetchProductCVEs(ctx context.Context, cpePrefix string) ([]CVE, error) {
	q := url.Values{}
	q.Set("virtualMatchString", cpePrefix)
	return c.pages(ctx, q)
}

func (c *Client) pages(ctx context.Context, q url.Values) ([]CVE, error) {
	var all []CVE
	q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
	for start := 0; ; {
		q.Set("startIndex", strconv.Itoa(start))
		body, err := c.get(ctx, c.NVDURL+"?"+q.Encode(), true)
		if err != nil {
			return all, err
		}
		r, cves, err := parseNVD(body)
		if err != nil {
			return all, fmt.Errorf("parse NVD response: %w", err)
		}
		all = append(all, cves...)
		start += max(r.ResultsPerPage, len(r.Vulnerabilities))
		if len(r.Vulnerabilities) == 0 || start >= r.TotalResults {
			return all, nil
		}
	}
}
