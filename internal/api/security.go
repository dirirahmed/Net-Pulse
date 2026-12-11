package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/intel"
	"github.com/dirirahmed/Net-Pulse/internal/models"
	"github.com/dirirahmed/Net-Pulse/internal/report"
	"github.com/dirirahmed/Net-Pulse/internal/result"
	"github.com/dirirahmed/Net-Pulse/internal/security"
)

// Intel is the vulnerability-intelligence service; *intel.Service.
type Intel interface {
	security.Intel
	Available() bool
	Status() intel.Status
	SyncNow()
	Kick()
	Summary(ctx context.Context) (intel.Summary, error)
	QueryCVEs(ctx context.Context, q intel.CVEQuery) ([]intel.CVE, int, error)
	QueryKEV(ctx context.Context, q intel.KEVQuery) ([]intel.KEV, int, error)
	Advisories(ctx context.Context, limit int) ([]intel.Advisory, error)
}

// ScanStore keeps on-demand scan history; *storage.Store.
type ScanStore interface {
	SaveScan(ctx context.Context, r models.ScanRecord) (int64, error)
	GetScan(ctx context.Context, id int64, owner string) (models.ScanRecord, error)
	ListScans(ctx context.Context, owner string, limit int) ([]models.ScanSummary, error)
	UpdateScanFindings(ctx context.Context, id int64, findings int, worst string) error
	DeleteScan(ctx context.Context, id int64, owner string) error
}

// WithIntel enables vulnerability intelligence and scan correlation.
func (s *Server) WithIntel(i Intel) *Server {
	s.intel = i
	return s
}

// WithScans enables scan history.
func (s *Server) WithScans(st ScanStore) *Server {
	s.scans = st
	return s
}

// storedScan is the JSON kept in scans.data.
type storedScan struct {
	Report   result.Report         `json:"report"`
	Services []fingerprint.Service `json:"services"`
}

const (
	maxScanList    = 100
	maxIntelPage   = 200
	visitorCookie  = "np_visitor"
	visitorIDBytes = 16
)

func (s *Server) securityRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/scans", s.handleListScans)
	mux.HandleFunc("GET /api/scans/compare", s.handleCompareScans)
	mux.HandleFunc("GET /api/scans/{id}", s.handleGetScan)
	mux.HandleFunc("DELETE /api/scans/{id}", s.handleDeleteScan)
	mux.HandleFunc("GET /api/scans/{id}/report", s.handleScanReport)
	mux.HandleFunc("GET /api/intel/status", s.handleIntelStatus)
	mux.HandleFunc("GET /api/intel/summary", s.handleIntelSummary)
	mux.HandleFunc("GET /api/intel/cves", s.handleIntelCVEs)
	mux.HandleFunc("GET /api/intel/kev", s.handleIntelKEV)
	mux.HandleFunc("GET /api/intel/advisories", s.handleIntelAdvisories)
	mux.HandleFunc("POST /api/intel/sync", s.handleIntelSync)
}

// analyzer returns the intel service for security.Analyze, or a true nil.
func (s *Server) analyzer() security.Intel {
	if s.intel == nil || !s.intel.Available() {
		return nil
	}
	return s.intel
}

func (s *Server) analyze(ctx context.Context, rep result.Report, services []fingerprint.Service) security.Report {
	return security.Analyze(ctx, rep, services, s.analyzer())
}

func worst(r security.Report) string {
	if len(r.Findings) == 0 {
		return ""
	}
	return r.Findings[0].Severity
}

// saveScan stores a finished scan; 0 when history is unavailable.
func (s *Server) saveScan(ctx context.Context, owner string, out storedScan, sec security.Report) int64 {
	if s.scans == nil {
		return 0
	}
	data, err := json.Marshal(out)
	if err != nil {
		return 0
	}
	open := 0
	if out.Report.Ports != nil {
		open = out.Report.Ports.Open
	}
	id, err := s.scans.SaveScan(ctx, models.ScanRecord{
		ScanSummary: models.ScanSummary{Time: out.Report.StartedAt.UTC(), Target: out.Report.Target.Raw, Host: out.Report.Target.Host,
			OpenPorts: open, Findings: len(sec.Findings), Worst: worst(sec)},
		Owner: owner, Data: data,
	})
	if err != nil {
		s.log.Warn("scan not saved", "err", err)
		return 0
	}
	return id
}

// ---- visitors (demo only) ----

type ownerKey struct{}

// visitor gives each demo visitor a random id cookie, so scan history is
// per browser instead of shared by everyone who opens the demo. Outside the
// demo the owner is always "" and no cookie is set.
func (s *Server) visitor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.demo || !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		id := ""
		if c, err := r.Cookie(visitorCookie); err == nil && validVisitor(c.Value) {
			id = c.Value
		} else {
			b := make([]byte, visitorIDBytes)
			if _, err := rand.Read(b); err == nil {
				id = hex.EncodeToString(b)
				http.SetCookie(w, &http.Cookie{
					Name: visitorCookie, Value: id, Path: "/", MaxAge: 7 * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteLaxMode,
					Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
				})
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ownerKey{}, id)))
	})
}

func validVisitor(v string) bool {
	if len(v) != visitorIDBytes*2 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// owner is "" locally and the visitor id in the demo. A demo request with no
// id (the cookie couldn't be made) gets a value no scan is stored under.
func owner(r *http.Request) string {
	if v, ok := r.Context().Value(ownerKey{}).(string); ok {
		if v == "" {
			return "-"
		}
		return v
	}
	return ""
}

// ---- scan history ----

func (s *Server) requireScans(w http.ResponseWriter) bool {
	if s.scans == nil {
		writeError(w, http.StatusServiceUnavailable, "scan history is unavailable (no history database)")
		return false
	}
	return true
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	if !s.requireScans(w) {
		return
	}
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, maxScanList)
	}
	list, err := s.scans.ListScans(r.Context(), owner(r), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ScanListResponse{Scans: list})
}

// loadScan reads and re-analyses a saved scan, so it reflects current intel.
func (s *Server) loadScan(ctx context.Context, w http.ResponseWriter, idText, own string) (models.ScanRecord, storedScan, security.Report, bool) {
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid scan id")
		return models.ScanRecord{}, storedScan{}, security.Report{}, false
	}
	rec, err := s.scans.GetScan(ctx, id, own)
	if err != nil {
		writeError(w, http.StatusNotFound, "unknown scan")
		return rec, storedScan{}, security.Report{}, false
	}
	var data storedScan
	if err := json.Unmarshal(rec.Data, &data); err != nil {
		writeError(w, http.StatusInternalServerError, "the saved scan could not be read")
		return rec, data, security.Report{}, false
	}
	sec := s.analyze(ctx, data.Report, data.Services)
	if len(sec.Findings) != rec.Findings || worst(sec) != rec.Worst {
		_ = s.scans.UpdateScanFindings(ctx, rec.ID, len(sec.Findings), worst(sec))
		rec.Findings, rec.Worst = len(sec.Findings), worst(sec)
	}
	return rec, data, sec, true
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	if !s.requireScans(w) {
		return
	}
	rec, data, sec, ok := s.loadScan(r.Context(), w, r.PathValue("id"), owner(r))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, ScanResponse{ID: rec.ID, Saved: true, Report: data.Report, Security: sec})
}

func (s *Server) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	if !s.requireScans(w) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid scan id")
		return
	}
	if err := s.scans.DeleteScan(r.Context(), id, owner(r)); err != nil {
		writeError(w, http.StatusNotFound, "unknown scan")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCompareScans(w http.ResponseWriter, r *http.Request) {
	if !s.requireScans(w) {
		return
	}
	q, own := r.URL.Query(), owner(r)
	recA, a, secA, ok := s.loadScan(r.Context(), w, q.Get("from"), own)
	if !ok {
		return
	}
	recB, b, secB, ok := s.loadScan(r.Context(), w, q.Get("to"), own)
	if !ok {
		return
	}
	if recB.Time.Before(recA.Time) { // always describe old -> new
		recA, recB, a, b, secA, secB = recB, recA, b, a, secB, secA
	}
	diff := security.Compare(
		security.Snapshot{Report: a.Report, Services: a.Services, Security: secA},
		security.Snapshot{Report: b.Report, Services: b.Services, Security: secB},
	)
	writeJSON(w, http.StatusOK, CompareResponse{From: recA.ScanSummary, To: recB.ScanSummary, Diff: diff})
}

// ---- intel ----

func (s *Server) requireIntel(w http.ResponseWriter) bool {
	if s.intel == nil || !s.intel.Available() {
		writeError(w, http.StatusServiceUnavailable, "vulnerability intelligence is unavailable (no history database)")
		return false
	}
	return true
}

func (s *Server) handleIntelStatus(w http.ResponseWriter, r *http.Request) {
	if s.intel == nil {
		writeJSON(w, http.StatusOK, intel.Status{Sources: []intel.SourceStatus{}})
		return
	}
	writeJSON(w, http.StatusOK, s.intel.Status())
}

func (s *Server) handleIntelSummary(w http.ResponseWriter, r *http.Request) {
	if !s.requireIntel(w) {
		return
	}
	sum, err := s.intel.Summary(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, IntelSummaryResponse{Status: s.intel.Status(), Summary: sum})
}

// page reads limit and offset.
func page(r *http.Request) (int, int) {
	limit, offset := 50, 0
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, maxIntelPage)
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && v > 0 {
		offset = v
	}
	return limit, offset
}

var validSeverities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "none": true}

func (s *Server) handleIntelCVEs(w http.ResponseWriter, r *http.Request) {
	if !s.requireIntel(w) {
		return
	}
	q := r.URL.Query()
	days := s.cfg.Get().Intel.CVEDays
	if v, err := strconv.Atoi(q.Get("days")); err == nil && v > 0 {
		days = min(v, 120)
	}
	cq := intel.CVEQuery{Since: time.Now().Add(-time.Duration(days) * 24 * time.Hour), Text: q.Get("q"), CWE: q.Get("cwe"), KEVOnly: q.Get("kev") == "1"}
	for _, sv := range strings.Split(q.Get("severity"), ",") {
		if sv = strings.ToLower(strings.TrimSpace(sv)); validSeverities[sv] {
			cq.Severity = append(cq.Severity, sv)
		}
	}
	cq.Limit, cq.Offset = page(r)
	cves, total, err := s.intel.QueryCVEs(r.Context(), cq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, CVEListResponse{CVEs: cves, Total: total, Days: days})
}

func (s *Server) handleIntelKEV(w http.ResponseWriter, r *http.Request) {
	if !s.requireIntel(w) {
		return
	}
	q := r.URL.Query()
	kq := intel.KEVQuery{Text: q.Get("q"), RansomwareOnly: q.Get("ransomware") == "1"}
	if v, err := strconv.Atoi(q.Get("days")); err == nil && v > 0 {
		kq.Since = time.Now().Add(-time.Duration(v) * 24 * time.Hour)
	}
	kq.Limit, kq.Offset = page(r)
	list, total, err := s.intel.QueryKEV(r.Context(), kq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, KEVListResponse{KEV: list, Total: total})
}

func (s *Server) handleIntelAdvisories(w http.ResponseWriter, r *http.Request) {
	if !s.requireIntel(w) {
		return
	}
	limit, _ := page(r)
	list, err := s.intel.Advisories(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, AdvisoryListResponse{Advisories: list})
}

func (s *Server) handleIntelSync(w http.ResponseWriter, r *http.Request) {
	if !s.requireIntel(w) || s.readOnly(w) || !requireJSON(w, r) {
		return
	}
	if !s.intel.Enabled() {
		writeError(w, http.StatusConflict, "vulnerability intelligence is turned off; enable it in Settings first")
		return
	}
	s.intel.SyncNow()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "syncing"})
}

// WithVersion sets the build version shown in reports.
func (s *Server) WithVersion(v string) *Server {
	s.version = v
	return s
}

// handleScanReport renders a saved scan as a standalone HTML report, with the
// device's current state and the change since the previous scan of the same
// host. ?download=1 makes the browser save it instead of showing it.
func (s *Server) handleScanReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireScans(w) {
		return
	}
	own := owner(r)
	rec, data, sec, ok := s.loadScan(r.Context(), w, r.PathValue("id"), own)
	if !ok {
		return
	}
	d := report.Data{Generated: time.Now(), Version: s.version, Demo: s.demo, Scan: rec.ScanSummary, Report: data.Report, Security: sec}
	if snap, ok := s.src.Snapshot(); ok {
		sys := &report.System{
			Host: s.src.Host(), Uptime: time.Duration(snap.UptimeSeconds) * time.Second, Health: s.src.Health(),
			CPU: snap.CPU, Memory: snap.Memory, GPU: snap.GPU, Disks: snap.Disks, Alerts: s.activeAlerts(),
		}
		if a, ok := s.collectAnalysis(r.Context()); ok {
			sys.Summary = a.report.Summary
		}
		d.System = sys
	}
	if prev, ok := s.previousScan(r.Context(), rec, own); ok {
		var pd storedScan
		if json.Unmarshal(prev.Data, &pd) == nil {
			psec := s.analyze(r.Context(), pd.Report, pd.Services)
			diff := security.Compare(
				security.Snapshot{Report: pd.Report, Services: pd.Services, Security: psec},
				security.Snapshot{Report: data.Report, Services: data.Services, Security: sec},
			)
			d.Previous, d.Diff = &prev.ScanSummary, &diff
		}
	}
	out, err := report.Render(d)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the report could not be rendered")
		return
	}
	disposition := "inline"
	if r.URL.Query().Get("download") == "1" {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", disposition+`; filename="`+report.Filename(d)+`"`)
	// The report is static: no scripts, no outside resources.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// previousScan finds the last scan of the same host before rec.
func (s *Server) previousScan(ctx context.Context, rec models.ScanRecord, own string) (models.ScanRecord, bool) {
	list, err := s.scans.ListScans(ctx, own, maxScanList)
	if err != nil {
		return models.ScanRecord{}, false
	}
	for _, sum := range list { // newest first
		if sum.ID != rec.ID && strings.EqualFold(sum.Host, rec.Host) && sum.Time.Before(rec.Time) {
			prev, err := s.scans.GetScan(ctx, sum.ID, own)
			return prev, err == nil
		}
	}
	return models.ScanRecord{}, false
}
