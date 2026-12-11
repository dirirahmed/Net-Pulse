package intel

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/config"
)

const (
	// productTTL is how long a product's CVE list is trusted before a
	// fresh lookup.
	productTTL = 24 * time.Hour
	// retryAfter spaces attempts at a source that failed.
	retryAfter   = 15 * time.Minute
	syncTick     = time.Minute
	lookupQueue  = 64
	storeTimeout = 30 * time.Second
)

// Fetcher is what Service needs from Client; tests replace it.
type Fetcher interface {
	FetchKEV(ctx context.Context) ([]KEV, error)
	FetchRecentCVEs(ctx context.Context, from, to time.Time) ([]CVE, error)
	FetchProductCVEs(ctx context.Context, cpePrefix string) ([]CVE, error)
	FetchAdvisories(ctx context.Context) ([]Advisory, error)
}

type Options struct {
	Config  *config.Store
	Store   Store // nil disables intel entirely
	Fetcher Fetcher
	HasKey  bool // an NVD API key is set (reported, never the key)
	Logger  *slog.Logger
	Now     func() time.Time
	// Force keeps intel on whatever the config says (the public demo).
	Force bool
}

// Service keeps the local intel copy fresh and answers product lookups.
type Service struct {
	o      Options
	log    *slog.Logger
	now    func() time.Time
	wake   chan struct{}
	lookup chan string

	mu       sync.Mutex
	status   map[string]SourceStatus
	pending  map[string]bool // queued or running product lookups
	failures map[string]time.Time
	loaded   bool
	force    bool // SyncNow: fetch every source on the next pass
}

func New(o Options) *Service {
	s := &Service{
		o: o, log: o.Logger, now: o.Now, wake: make(chan struct{}, 1), lookup: make(chan string, lookupQueue),
		status: map[string]SourceStatus{}, pending: map[string]bool{}, failures: map[string]time.Time{},
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// Enabled reports whether feeds are fetched and scans correlated.
func (s *Service) Enabled() bool {
	if s == nil || s.o.Store == nil {
		return false
	}
	return s.o.Force || s.o.Config.Get().Intel.Enabled
}

// Available reports whether the local intel database exists at all.
func (s *Service) Available() bool { return s != nil && s.o.Store != nil }

// Run syncs feeds and performs product lookups until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	if s.o.Store == nil {
		return
	}
	s.loadStatus(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.lookupWorker(ctx)
	}()
	t := time.NewTicker(syncTick)
	defer t.Stop()
	for {
		if s.Enabled() {
			s.syncDue(ctx)
		}
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// SyncNow refreshes every source on the next pass, regardless of age.
func (s *Service) SyncNow() {
	s.mu.Lock()
	s.force = true
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) loadStatus(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	list, err := s.o.Store.SourceStatuses(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loaded = true
	if err != nil {
		s.log.Warn("intel status unavailable", "err", err)
		return
	}
	for _, st := range list {
		s.status[st.Source] = st
	}
}

// due reports whether a source should be fetched now.
func (s *Service) due(source string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.force {
		return true
	}
	st := s.status[source]
	now := s.now()
	refresh := time.Duration(s.o.Config.Get().Intel.RefreshHours) * time.Hour
	if st.LastAttempt != nil && now.Sub(*st.LastAttempt) < retryAfter && (st.LastSuccess == nil || st.LastAttempt.After(*st.LastSuccess)) {
		return false // failed recently
	}
	return st.LastSuccess == nil || now.Sub(*st.LastSuccess) >= refresh
}

func (s *Service) syncDue(ctx context.Context) {
	for _, src := range []string{SourceKEV, SourceAdvisories, SourceNVD} {
		if ctx.Err() != nil {
			return
		}
		if s.due(src) {
			s.syncSource(ctx, src)
		}
	}
	s.mu.Lock()
	s.force = false
	s.mu.Unlock()
}

func (s *Service) syncSource(ctx context.Context, src string) {
	start := s.now()
	n, err := s.fetch(ctx, src)
	if ctx.Err() != nil {
		return
	}
	st := SourceStatus{Source: src, LastAttempt: &start, Items: n}
	s.mu.Lock()
	prev := s.status[src]
	s.mu.Unlock()
	if err != nil {
		st.Error, st.LastSuccess, st.Items = err.Error(), prev.LastSuccess, prev.Items
		s.log.Warn("intel sync failed", "source", src, "err", err)
	} else {
		st.LastSuccess = &start
		s.log.Info("intel synced", "source", src, "items", n, "took", s.now().Sub(start).Round(time.Millisecond))
	}
	s.mu.Lock()
	s.status[src] = st
	s.mu.Unlock()
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	if err := s.o.Store.SaveSourceStatus(sctx, st); err != nil {
		s.log.Warn("intel status not saved", "err", err)
	}
}

func (s *Service) fetch(ctx context.Context, src string) (int, error) {
	sctx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	}
	switch src {
	case SourceKEV:
		entries, err := s.o.Fetcher.FetchKEV(ctx)
		if err != nil {
			return 0, err
		}
		if len(entries) == 0 {
			return 0, errors.New("the KEV catalog was empty")
		}
		c, cancel := sctx()
		defer cancel()
		return len(entries), s.o.Store.ReplaceKEV(c, entries)
	case SourceAdvisories:
		items, err := s.o.Fetcher.FetchAdvisories(ctx)
		if err != nil {
			return 0, err
		}
		c, cancel := sctx()
		defer cancel()
		return len(items), s.o.Store.ReplaceAdvisories(c, items)
	case SourceNVD:
		days := s.o.Config.Get().Intel.CVEDays
		to := s.now().UTC()
		from := to.Add(-time.Duration(days) * 24 * time.Hour)
		cves, err := s.o.Fetcher.FetchRecentCVEs(ctx, from, to)
		if len(cves) > 0 {
			c, cancel := sctx()
			if serr := s.o.Store.UpsertCVEs(c, cves); serr != nil && err == nil {
				err = serr
			}
			_, _ = s.o.Store.PruneCVEs(c, from)
			cancel()
		}
		return len(cves), err
	}
	return 0, errors.New("unknown source")
}

// Status is what the API reports about intel.
type Status struct {
	Enabled        bool           `json:"enabled"`
	Available      bool           `json:"available"`
	NVDKey         bool           `json:"nvdKey"`
	Sources        []SourceStatus `json:"sources"`
	PendingLookups int            `json:"pendingLookups"`
}

func (s *Service) Status() Status {
	if s == nil {
		return Status{Sources: []SourceStatus{}}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Enabled: s.Enabled(), Available: s.Available(), NVDKey: s.o.HasKey, PendingLookups: len(s.pending)}
	for _, src := range []string{SourceKEV, SourceNVD, SourceAdvisories} {
		v := s.status[src]
		v.Source = src
		st.Sources = append(st.Sources, v)
	}
	return st
}

// ---- product lookups ----

// ProductCVEs returns the cached CVEs recorded for a product. looked is
// false when the product was never looked up; Request queues a lookup (and
// refreshes one older than a day).
func (s *Service) ProductCVEs(ctx context.Context, cpe string) (cves []CVE, looked bool, err error) {
	ids, _, ok, err := s.o.Store.ProductCVEs(ctx, cpe)
	if err != nil || !ok {
		return nil, false, err
	}
	cves, err = s.o.Store.CVEsByID(ctx, ids)
	return cves, err == nil, err
}

// Request queues lookups for products without a fresh CVE list and returns
// how many are still pending.
func (s *Service) Request(ctx context.Context, cpes []string) int {
	if !s.Enabled() {
		return 0
	}
	pending := 0
	seen := map[string]bool{}
	for _, cpe := range cpes {
		if seen[cpe] {
			continue
		}
		seen[cpe] = true
		_, at, ok, err := s.o.Store.ProductCVEs(ctx, cpe)
		if err == nil && ok && s.now().Sub(at) < productTTL {
			continue
		}
		s.mu.Lock()
		failedAt, failed := s.failures[cpe]
		if failed && s.now().Sub(failedAt) < retryAfter {
			s.mu.Unlock()
			continue
		}
		if !s.pending[cpe] {
			select {
			case s.lookup <- cpe:
				s.pending[cpe] = true
			default: // queue full; the next request will try again
			}
		}
		if s.pending[cpe] {
			pending++
		}
		s.mu.Unlock()
	}
	return pending
}

// Pending reports whether a product lookup is queued or running.
func (s *Service) Pending(cpe string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending[cpe]
}

func (s *Service) lookupWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case cpe := <-s.lookup:
			cves, err := s.o.Fetcher.FetchProductCVEs(ctx, cpe)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
				ids := make([]string, len(cves))
				for i, c := range cves {
					ids[i] = c.ID
				}
				if err = s.o.Store.UpsertCVEs(sctx, cves); err == nil {
					err = s.o.Store.SaveProductCVEs(sctx, cpe, s.now(), ids)
				}
				cancel()
			}
			s.mu.Lock()
			delete(s.pending, cpe)
			if err != nil {
				s.failures[cpe] = s.now()
				s.log.Warn("intel product lookup failed", "cpe", cpe, "err", err)
			} else {
				delete(s.failures, cpe)
				s.log.Info("intel product lookup", "cpe", cpe, "cves", len(cves))
			}
			s.mu.Unlock()
		}
	}
}

// ---- read side for the intel pages ----

func (s *Service) KEVMap(ctx context.Context) (map[string]KEV, error) {
	return s.o.Store.KEVMap(ctx)
}

func (s *Service) QueryCVEs(ctx context.Context, q CVEQuery) ([]CVE, int, error) {
	return s.o.Store.QueryCVEs(ctx, q)
}

func (s *Service) QueryKEV(ctx context.Context, q KEVQuery) ([]KEV, int, error) {
	return s.o.Store.QueryKEV(ctx, q)
}

func (s *Service) Advisories(ctx context.Context, limit int) ([]Advisory, error) {
	return s.o.Store.ListAdvisories(ctx, limit)
}

// Count is one bar of a breakdown.
type Count struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// Summary describes recent activity for the trends panel.
type Summary struct {
	Days        int     `json:"days"`
	Total       int     `json:"total"`
	BySeverity  []Count `json:"bySeverity"`
	TopCWEs     []Count `json:"topCwes"`
	ByWeek      []Count `json:"byWeek"` // ISO week start date -> new CVEs
	KEVAdded    int     `json:"kevAdded"`
	KEVVendors  []Count `json:"kevVendors"`
	KEVRansom   int     `json:"kevRansomware"`
	KEVTotal    int     `json:"kevTotal"`
	CriticalKEV int     `json:"criticalKev"` // recent CVEs that are also in KEV
}

const summaryLimit = 20000

// Summary aggregates the local copy: what was published and exploited lately.
func (s *Service) Summary(ctx context.Context) (Summary, error) {
	days := s.o.Config.Get().Intel.CVEDays
	since := s.now().Add(-time.Duration(days) * 24 * time.Hour)
	out := Summary{Days: days}
	cves, total, err := s.o.Store.QueryCVEs(ctx, CVEQuery{Since: since, Limit: summaryLimit})
	if err != nil {
		return out, err
	}
	out.Total = total
	sev, cwe, week := map[string]int{}, map[string]int{}, map[string]int{}
	for _, c := range cves {
		k := c.Severity
		if k == "" {
			k = "unscored"
		}
		sev[k]++
		for _, w := range c.CWEs {
			cwe[w]++
		}
		week[weekStart(c.Published)]++
		if c.KEV {
			out.CriticalKEV++
		}
	}
	kev, err := s.o.Store.KEVMap(ctx)
	if err != nil {
		return out, err
	}
	out.KEVTotal = len(kev)
	vendors := map[string]int{}
	for _, k := range kev {
		if k.DateAdded.After(since) {
			out.KEVAdded++
			vendors[k.Vendor]++
			if k.Ransomware {
				out.KEVRansom++
			}
		}
	}
	for _, key := range []string{"critical", "high", "medium", "low", "none", "unscored"} {
		if sev[key] > 0 {
			out.BySeverity = append(out.BySeverity, Count{key, sev[key]})
		}
	}
	out.TopCWEs = top(cwe, 8)
	out.KEVVendors = top(vendors, 8)
	for k, v := range week {
		out.ByWeek = append(out.ByWeek, Count{k, v})
	}
	sort.Slice(out.ByWeek, func(i, j int) bool { return out.ByWeek[i].Key < out.ByWeek[j].Key })
	return out, nil
}

func top(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func weekStart(t time.Time) string {
	t = t.UTC()
	offset := (int(t.Weekday()) + 6) % 7 // Monday = 0
	return t.AddDate(0, 0, -offset).Format("2006-01-02")
}

// Kick wakes the sync loop, e.g. right after intel is enabled in Settings.
func (s *Service) Kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
