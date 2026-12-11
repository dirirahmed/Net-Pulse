// Package fingerprint identifies the software behind open ports from what the
// services announce about themselves: the greeting that SSH, FTP, SMTP, POP3,
// IMAP and MySQL servers send as soon as a client connects, and the Server and
// X-Powered-By headers of an HTTP response the scan already made.
//
// It is passive in the sense that matters: for banner ports it connects and
// reads, without sending a request, a payload or credentials. Versions come
// from the service's own claim, which can be hidden, faked or (often, on
// Linux distributions) older than the patches actually applied, so a version
// is evidence, never proof.
package fingerprint

import (
	"context"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/dirirahmed/Net-Pulse/internal/result"
)

// Service is one identified piece of software.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // ssh, ftp, smtp, pop3, imap, mysql, http
	// Product is a stable key such as "openssh"; Name is for display.
	Product string `json:"product,omitempty"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// CPEs are CPE 2.3 vendor:product prefixes used to look up CVEs, e.g.
	// "cpe:2.3:a:openbsd:openssh". Empty when the product isn't mapped.
	CPEs []string `json:"cpes,omitempty"`
	// Source says where the claim came from: "banner" or "http-header".
	Source string `json:"source"`
	// Evidence is the banner or header line, cleaned and shortened.
	Evidence string `json:"evidence"`
	// Confidence is "high" when a product and version were parsed, "medium"
	// with a product but no version, "low" when only the protocol is known.
	Confidence string `json:"confidence"`
}

// Key identifies a service across scans, for comparing them.
func (s Service) Key() string { return strconv.Itoa(s.Port) + "/" + s.Protocol + "/" + s.Source }

// Label is "OpenSSH 8.2p1", "nginx" or "ssh" for display.
func (s Service) Label() string {
	name := s.Name
	if name == "" {
		name = s.Protocol
	}
	if s.Version != "" {
		return name + " " + s.Version
	}
	return name
}

// bannerPorts are server-first protocols: the server speaks first.
var bannerPorts = map[int]string{
	21: "ftp", 22: "ssh", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp", 2222: "ssh", 2525: "smtp", 3306: "mysql",
}

// BannerProtocol reports whether a port is grabbed, and as what.
func BannerProtocol(port int) (string, bool) {
	p, ok := bannerPorts[port]
	return p, ok
}

const (
	maxBanner      = 1024
	maxEvidence    = 160
	bannerParallel = 4
)

// Options configures Grab.
type Options struct {
	// Dialer must be the caller's policy dialer (for example the safety
	// guard's); every connection goes through it.
	Dialer  *net.Dialer
	Timeout time.Duration // per connection; default 3 s
}

// Grab reads the greetings of the banner ports among ports, at most four at a
// time. Ports that close, time out or say nothing are left out.
func Grab(ctx context.Context, host string, ports []int, o Options) []Service {
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{}
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	var (
		mu  sync.Mutex
		out []Service
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, bannerParallel)
	for _, port := range ports {
		proto, ok := bannerPorts[port]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(port int, proto string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			raw, err := readBanner(ctx, o.Dialer, net.JoinHostPort(host, strconv.Itoa(port)), o.Timeout)
			if err != nil || len(raw) == 0 {
				return
			}
			svc := Parse(proto, raw)
			svc.Port = port
			mu.Lock()
			out = append(out, svc)
			mu.Unlock()
		}(port, proto)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func readBanner(ctx context.Context, d *net.Dialer, addr string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, maxBanner)
	n, err := conn.Read(buf)
	if n > 0 {
		return buf[:n], nil
	}
	return nil, err
}

// FromHTTP identifies software from the headers of an HTTP result.
func FromHTTP(h *result.HTTPResult, port int) []Service {
	if h == nil || h.Status != result.StatusOK {
		return nil
	}
	var out []Service
	for _, header := range []string{"Server", "X-Powered-By"} {
		v := strings.TrimSpace(h.Headers[header])
		if v == "" {
			continue
		}
		svc := identify("http", v)
		svc.Port, svc.Source = port, "http-header"
		svc.Evidence = clean(header + ": " + v)
		out = append(out, svc)
	}
	return out
}

// Parse identifies software in a raw greeting.
func Parse(protocol string, raw []byte) Service {
	text := string(raw)
	if protocol == "mysql" {
		text = mysqlVersion(raw)
	}
	svc := identify(protocol, firstLine(text))
	svc.Source = "banner"
	svc.Evidence = clean(firstLine(text))
	return svc
}

// mysqlVersion extracts the server version from a MySQL handshake: after the
// 4-byte packet header and a protocol byte (10) comes a NUL-terminated string.
func mysqlVersion(raw []byte) string {
	if len(raw) < 6 || raw[4] != 10 {
		return ""
	}
	rest := raw[5:]
	if i := strings.IndexByte(string(rest), 0); i > 0 {
		v := string(rest[:i])
		if strings.Contains(strings.ToLower(v), "mariadb") {
			return "MariaDB " + v
		}
		return "MySQL " + v
	}
	return ""
}

type product struct {
	key, name string
	re        *regexp.Regexp // first group, if any, is the version
	cpes      []string
}

const ver = `(\d+(?:\.\d+)+(?:[a-z]\d*|p\d+)?)`

// products is checked in order; the first match wins.
var products = []product{
	{"openssh", "OpenSSH", regexp.MustCompile(`(?i)OpenSSH[_-]` + ver), []string{"cpe:2.3:a:openbsd:openssh"}},
	{"dropbear", "Dropbear SSH", regexp.MustCompile(`(?i)dropbear[_-]?(\d{4}\.\d+)`), []string{"cpe:2.3:a:dropbear_ssh_project:dropbear_ssh"}},
	{"vsftpd", "vsftpd", regexp.MustCompile(`(?i)vsftpd\s*\(?` + ver), []string{"cpe:2.3:a:beasts:vsftpd"}},
	{"proftpd", "ProFTPD", regexp.MustCompile(`(?i)ProFTPD\s+` + ver), []string{"cpe:2.3:a:proftpd:proftpd"}},
	{"pure-ftpd", "Pure-FTPd", regexp.MustCompile(`(?i)Pure-FTPd`), []string{"cpe:2.3:a:pureftpd:pure-ftpd"}},
	{"filezilla-server", "FileZilla Server", regexp.MustCompile(`(?i)FileZilla Server\s*(?:version\s*)?` + ver + `?`), []string{"cpe:2.3:a:filezilla-project:filezilla_server"}},
	{"exim", "Exim", regexp.MustCompile(`(?i)Exim\s+` + ver), []string{"cpe:2.3:a:exim:exim"}},
	{"postfix", "Postfix", regexp.MustCompile(`(?i)Postfix`), []string{"cpe:2.3:a:postfix:postfix"}},
	{"sendmail", "Sendmail", regexp.MustCompile(`(?i)Sendmail\s+` + ver), []string{"cpe:2.3:a:sendmail:sendmail"}},
	{"dovecot", "Dovecot", regexp.MustCompile(`(?i)Dovecot`), []string{"cpe:2.3:a:dovecot:dovecot"}},
	{"mariadb", "MariaDB", regexp.MustCompile(`(?i)MariaDB\s+(?:\d+\.\d+\.\d+-)?(\d+\.\d+\.\d+)`), []string{"cpe:2.3:a:mariadb:mariadb"}},
	{"mysql", "MySQL", regexp.MustCompile(`(?i)MySQL\s+(\d+\.\d+\.\d+)`), []string{"cpe:2.3:a:oracle:mysql"}},
	{"nginx", "nginx", regexp.MustCompile(`(?i)nginx(?:/` + ver + `)?`), []string{"cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx"}},
	{"openresty", "OpenResty", regexp.MustCompile(`(?i)openresty(?:/` + ver + `)?`), []string{"cpe:2.3:a:openresty:openresty"}},
	{"apache-httpd", "Apache httpd", regexp.MustCompile(`(?i)Apache(?:/` + ver + `)?(?:\s|$|\()`), []string{"cpe:2.3:a:apache:http_server"}},
	{"iis", "Microsoft IIS", regexp.MustCompile(`(?i)Microsoft-IIS(?:/(\d+\.\d+))?`), []string{"cpe:2.3:a:microsoft:internet_information_services"}},
	{"lighttpd", "lighttpd", regexp.MustCompile(`(?i)lighttpd(?:/` + ver + `)?`), []string{"cpe:2.3:a:lighttpd:lighttpd"}},
	{"caddy", "Caddy", regexp.MustCompile(`(?i)^Caddy`), []string{"cpe:2.3:a:caddyserver:caddy"}},
	{"php", "PHP", regexp.MustCompile(`(?i)PHP(?:/` + ver + `)?`), []string{"cpe:2.3:a:php:php"}},
	{"express", "Express", regexp.MustCompile(`(?i)^Express$`), nil},
	{"aspnet", "ASP.NET", regexp.MustCompile(`(?i)ASP\.NET`), nil},
	{"cloudflare", "Cloudflare", regexp.MustCompile(`(?i)^cloudflare$`), nil},
	{"gws", "Google Web Server", regexp.MustCompile(`(?i)^gws$`), nil},
	{"github", "GitHub.com", regexp.MustCompile(`(?i)^GitHub\.com$`), nil},
}

func identify(protocol, line string) Service {
	svc := Service{Protocol: protocol, Confidence: "low"}
	for _, p := range products {
		m := p.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		svc.Product, svc.Name, svc.CPEs, svc.Confidence = p.key, p.name, p.cpes, "medium"
		if len(m) > 1 && m[1] != "" {
			svc.Version, svc.Confidence = m[1], "high"
		}
		return svc
	}
	return svc
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

// clean keeps printable text only and shortens it, so a hostile banner can't
// inject control characters into logs, the UI or a report.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
		if b.Len() >= maxEvidence {
			b.WriteString("…")
			break
		}
	}
	return strings.TrimSpace(b.String())
}
