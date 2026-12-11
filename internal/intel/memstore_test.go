package intel

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// memStore is an in-memory Store for tests; storage.Store is the real one.
type memStore struct {
	mu       sync.Mutex
	kev      map[string]KEV
	cves     map[string]CVE
	products map[string]struct {
		at  time.Time
		ids []string
	}
	adv    []Advisory
	status map[string]SourceStatus
}

func newMem() *memStore {
	return &memStore{kev: map[string]KEV{}, cves: map[string]CVE{}, status: map[string]SourceStatus{},
		products: map[string]struct {
			at  time.Time
			ids []string
		}{}}
}

func (m *memStore) ReplaceKEV(_ context.Context, e []KEV) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kev = map[string]KEV{}
	for _, k := range e {
		m.kev[k.CVE] = k
	}
	return nil
}
func (m *memStore) KEVMap(context.Context) (map[string]KEV, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]KEV{}
	for k, v := range m.kev {
		out[k] = v
	}
	return out, nil
}
func (m *memStore) QueryKEV(_ context.Context, q KEVQuery) ([]KEV, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []KEV
	for _, k := range m.kev {
		if q.Text == "" || strings.Contains(strings.ToLower(k.Vendor+k.Product+k.CVE), strings.ToLower(q.Text)) {
			out = append(out, k)
		}
	}
	return out, len(out), nil
}
func (m *memStore) UpsertCVEs(_ context.Context, cves []CVE) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range cves {
		m.cves[c.ID] = c
	}
	return nil
}
func (m *memStore) CVEsByID(_ context.Context, ids []string) ([]CVE, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []CVE
	for _, id := range ids {
		if c, ok := m.cves[id]; ok {
			out = append(out, c)
		}
	}
	return out, nil
}
func (m *memStore) QueryCVEs(_ context.Context, q CVEQuery) ([]CVE, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []CVE
	for _, c := range m.cves {
		if c.Published.Before(q.Since) {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, len(out), nil
}
func (m *memStore) PruneCVEs(context.Context, time.Time) (int64, error) { return 0, nil }
func (m *memStore) SaveProductCVEs(_ context.Context, cpe string, at time.Time, ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.products[cpe] = struct {
		at  time.Time
		ids []string
	}{at, ids}
	return nil
}
func (m *memStore) ProductCVEs(_ context.Context, cpe string) ([]string, time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.products[cpe]
	return p.ids, p.at, ok, nil
}
func (m *memStore) ReplaceAdvisories(_ context.Context, a []Advisory) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.adv = a
	return nil
}
func (m *memStore) ListAdvisories(context.Context, int) ([]Advisory, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.adv, nil
}
func (m *memStore) SaveSourceStatus(_ context.Context, s SourceStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status[s.Source] = s
	return nil
}
func (m *memStore) SourceStatuses(context.Context) ([]SourceStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SourceStatus
	for _, s := range m.status {
		out = append(out, s)
	}
	return out, nil
}
