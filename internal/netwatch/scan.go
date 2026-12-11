package netwatch

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/engine"
	"github.com/dirirahmed/Net-Pulse/internal/fingerprint"
	"github.com/dirirahmed/Net-Pulse/internal/result"
	"github.com/dirirahmed/Net-Pulse/internal/safety"
)

const (
	// MaxScanPorts caps a port scan started from the dashboard. The CLI has
	// no cap because whoever runs it owns the machine and the target.
	MaxScanPorts = 1024
	// scanConcurrency is lower than the CLI's default: the agent is a
	// background process and shouldn't burst hundreds of connections.
	scanConcurrency = 50
	scanBudget      = 60 * time.Second
)

// ErrScanBusy means another on-demand scan is still running.
var ErrScanBusy = errors.New("a scan is already running; try again when it finishes")

// ScanRequest is an on-demand diagnostics run. The caller parses and
// validates the target, checks and ports.
type ScanRequest struct {
	Target result.Target
	Checks engine.Checks
	Ports  []int
}

// ScanOutcome is a diagnostics report plus the software identified on the
// open ports.
type ScanOutcome struct {
	Report   result.Report
	Services []fingerprint.Service
}

// Scan runs one diagnostics pass through the target guard, then reads the
// greetings of open banner ports and the HTTP headers to identify software.
// It returns a *safety.BlockedError when the target is refused by policy,
// ErrScanBusy when another scan is running, and otherwise always a report:
// failures such as an unresolvable name belong in the report, as in the CLI.
func (s *Service) Scan(ctx context.Context, req ScanRequest) (ScanOutcome, error) {
	if !s.scanMu.TryLock() {
		return ScanOutcome{}, ErrScanBusy
	}
	defer s.scanMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, scanBudget)
	defer cancel()
	n := s.cfg.Get().Network
	guard := &safety.Guard{AllowPrivate: n.AllowPrivateTargets}
	if err := guard.CheckTarget(ctx, req.Target.Host); err != nil {
		var blocked *safety.BlockedError
		if errors.As(err, &blocked) {
			return ScanOutcome{}, blocked
		}
		// Not resolvable right now: let the DNS check report that. The
		// guarded dialer still refuses whatever the name resolves to later.
	}

	opts := engine.DefaultOptions()
	opts.Checks = req.Checks
	if len(req.Ports) > 0 {
		opts.Ports = req.Ports
	}
	opts.Concurrency = scanConcurrency
	opts.TotalTimeout = scanBudget
	opts.Dialer = guard.Dialer()
	opts.DisableProxy = !n.AllowPrivateTargets
	rep := s.run(ctx, req.Target, opts)
	return ScanOutcome{Report: rep, Services: s.identify(ctx, rep, guard)}, nil
}

// identify fingerprints the report's open ports (or the target port when no
// port scan ran) and its HTTP response.
func (s *Service) identify(ctx context.Context, rep result.Report, guard *safety.Guard) []fingerprint.Service {
	host := rep.Target.Host
	var ports []int
	for _, p := range rep.Ports.OpenPorts() {
		ports = append(ports, p.Port)
	}
	if len(ports) == 0 && rep.TCP != nil && rep.TCP.Status == result.StatusOK && rep.Target.Port != 0 {
		ports = append(ports, rep.Target.Port)
	}
	services := []fingerprint.Service{}
	if host != "" && len(ports) > 0 && ctx.Err() == nil {
		services = append(services, s.grab(ctx, host, ports, fingerprint.Options{Dialer: guard.Dialer(), Timeout: bannerTimeout})...)
	}
	if rep.HTTP != nil {
		services = append(services, fingerprint.FromHTTP(rep.HTTP, httpPort(rep))...)
	}
	return services
}

const bannerTimeout = 3 * time.Second

// httpPort is the port the HTTP check used.
func httpPort(rep result.Report) int {
	if rep.Target.Port != 0 {
		return rep.Target.Port
	}
	if u, err := url.Parse(rep.HTTP.URL); err == nil {
		if p, err := strconv.Atoi(u.Port()); err == nil {
			return p
		}
		if u.Scheme == "http" {
			return 80
		}
	}
	return 443
}

// CheckAllowed reports whether a target would pass the guard right now. It
// returns a *safety.BlockedError for a refused target and nil otherwise; a
// name that doesn't resolve yet is allowed, since it may be temporary.
func (s *Service) CheckAllowed(ctx context.Context, raw string) error {
	t, err := engine.ParseTarget(raw)
	if err != nil {
		return err
	}
	guard := &safety.Guard{AllowPrivate: s.cfg.Get().Network.AllowPrivateTargets}
	var blocked *safety.BlockedError
	if err := guard.CheckTarget(ctx, t.Host); errors.As(err, &blocked) {
		return blocked
	}
	return nil
}
