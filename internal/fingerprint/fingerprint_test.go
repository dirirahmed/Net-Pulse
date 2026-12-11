package fingerprint

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dirirahmed/Net-Pulse/internal/result"
)

func TestParseBanners(t *testing.T) {
	cases := []struct {
		proto, banner, product, version, confidence string
	}{
		{"ssh", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n", "openssh", "8.2p1", "high"},
		{"ssh", "SSH-2.0-OpenSSH_9.6\r\n", "openssh", "9.6", "high"},
		{"ssh", "SSH-2.0-dropbear_2022.83\r\n", "dropbear", "2022.83", "high"},
		{"ftp", "220 (vsFTPd 3.0.3)\r\n", "vsftpd", "3.0.3", "high"},
		{"ftp", "220 ProFTPD 1.3.5e Server (Debian)\r\n", "proftpd", "1.3.5e", "high"},
		{"smtp", "220 mail.example.com ESMTP Exim 4.94.2 Mon, 1 Jan\r\n", "exim", "4.94.2", "high"},
		{"smtp", "220 mx.example.com ESMTP Postfix (Ubuntu)\r\n", "postfix", "", "medium"},
		{"imap", "* OK [CAPABILITY IMAP4rev1] Dovecot (Ubuntu) ready.\r\n", "dovecot", "", "medium"},
		{"ftp", "220 Welcome\r\n", "", "", "low"},
	}
	for _, c := range cases {
		s := Parse(c.proto, []byte(c.banner))
		if s.Product != c.product || s.Version != c.version || s.Confidence != c.confidence {
			t.Errorf("%q: got %s %q %s", c.banner, s.Product, s.Version, s.Confidence)
		}
		if strings.ContainsAny(s.Evidence, "\r\n") {
			t.Errorf("evidence not cleaned: %q", s.Evidence)
		}
	}
}

func TestParseMySQLHandshake(t *testing.T) {
	// Packet header (length 3 bytes + sequence), protocol 10, version, NUL.
	pkt := append([]byte{0x4a, 0, 0, 0, 10}, []byte("8.0.35\x00rest-of-handshake")...)
	if s := Parse("mysql", pkt); s.Product != "mysql" || s.Version != "8.0.35" {
		t.Errorf("mysql: %+v", s)
	}
	pkt = append([]byte{0x4a, 0, 0, 0, 10}, []byte("5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\x00")...)
	if s := Parse("mysql", pkt); s.Product != "mariadb" || s.Version != "10.6.12" {
		t.Errorf("mariadb: %+v", s)
	}
}

func TestFromHTTP(t *testing.T) {
	h := &result.HTTPResult{Status: result.StatusOK, Headers: map[string]string{"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"}}
	got := FromHTTP(h, 443)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Product != "apache-httpd" || got[0].Version != "2.4.41" || got[0].Port != 443 || got[0].Source != "http-header" {
		t.Errorf("server = %+v", got[0])
	}
	if got[1].Product != "php" || got[1].Version != "7.4.3" {
		t.Errorf("powered-by = %+v", got[1])
	}
	for in, want := range map[string]string{"nginx/1.18.0 (Ubuntu)": "1.18.0", "nginx": "", "Microsoft-IIS/10.0": "10.0", "cloudflare": ""} {
		s := FromHTTP(&result.HTTPResult{Status: result.StatusOK, Headers: map[string]string{"Server": in}}, 80)
		if len(s) != 1 || s[0].Version != want || s[0].Product == "" {
			t.Errorf("%q: %+v", in, s)
		}
	}
	if FromHTTP(&result.HTTPResult{Status: result.StatusError}, 80) != nil {
		t.Error("failed requests have no headers to read")
	}
}

func TestCleanStripsControlCharacters(t *testing.T) {
	s := Parse("ftp", []byte("220 \x1b[31mevil\x07 "+strings.Repeat("A", 400)))
	if strings.ContainsAny(s.Evidence, "\x1b\x07") || len([]rune(s.Evidence)) > maxEvidence+1 {
		t.Errorf("evidence = %q", s.Evidence)
	}
}

// listen serves banner to every connection on a loopback port.
func listen(t *testing.T, banner string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if banner != "" {
				c.Write([]byte(banner))
			}
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestGrabReadsGreetingsOverRealSockets(t *testing.T) {
	sshPort := listen(t, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
	silent := listen(t, "")
	bannerPorts[sshPort], bannerPorts[silent] = "ssh", "ftp"
	defer delete(bannerPorts, sshPort)
	defer delete(bannerPorts, silent)

	got := Grab(context.Background(), "127.0.0.1", []int{sshPort, silent, 80}, Options{Timeout: 300 * time.Millisecond})
	if len(got) != 1 || got[0].Port != sshPort || got[0].Version != "8.9p1" {
		t.Fatalf("got %+v", got)
	}
	if got[0].Key() != strconv.Itoa(sshPort)+"/ssh/banner" || got[0].Label() != "OpenSSH 8.9p1" {
		t.Errorf("key/label = %s / %s", got[0].Key(), got[0].Label())
	}
}
