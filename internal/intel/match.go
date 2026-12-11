package intel

import (
	"strconv"
	"strings"
	"unicode"
)

// Product CVE lookups download every CVE recorded for a product and decide
// locally which apply to the detected version, from the CVE's applicability
// rules. That keeps one request per product (the NVD allows few), works
// offline afterwards, and is unit-testable.

// cpeFields splits "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*".
func cpeFields(cpe string) []string { return strings.Split(cpe, ":") }

// SameProduct reports whether criteria names the product of prefix
// ("cpe:2.3:a:vendor:product").
func SameProduct(criteria, prefix string) bool {
	c, p := cpeFields(criteria), cpeFields(prefix)
	if len(c) < 5 || len(p) < 5 {
		return false
	}
	return strings.EqualFold(c[3], p[3]) && strings.EqualFold(c[4], p[4])
}

// Affects reports whether a vulnerable rule covers version of the product.
// An unknown version never matches: a guess is not evidence.
func (m CPEMatch) Affects(prefix, version string) bool {
	if !m.Vulnerable || version == "" || !SameProduct(m.Criteria, prefix) {
		return false
	}
	f := cpeFields(m.Criteria)
	ver, update := "*", "*"
	if len(f) > 5 {
		ver = f[5]
	}
	if len(f) > 6 {
		update = f[6]
	}
	if ver != "*" && ver != "-" {
		// A specific version: "8.2" with update "p1" is 8.2p1. With any
		// update, 8.2 covers 8.2p1, 8.2p2 and so on.
		if update != "*" && update != "-" {
			return CompareVersions(ver+update, version) == 0
		}
		return hasVersionPrefix(version, ver)
	}
	bounded := false
	if v := m.VersionStartIncluding; v != "" {
		bounded = true
		if CompareVersions(version, v) < 0 {
			return false
		}
	}
	if v := m.VersionStartExcluding; v != "" {
		bounded = true
		if CompareVersions(version, v) <= 0 {
			return false
		}
	}
	if v := m.VersionEndIncluding; v != "" {
		bounded = true
		if CompareVersions(version, v) > 0 {
			return false
		}
	}
	if v := m.VersionEndExcluding; v != "" {
		bounded = true
		if CompareVersions(version, v) >= 0 {
			return false
		}
	}
	// "Every version, no bounds" is too broad to call a version match.
	return bounded
}

// MatchingCVEs returns the CVEs whose rules cover version of the product.
func MatchingCVEs(cves []CVE, prefix, version string) []CVE {
	var out []CVE
	for _, c := range cves {
		for _, m := range c.Matches {
			if m.Affects(prefix, version) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// token is one run of digits or letters in a version string.
type token struct {
	num   int
	text  string
	isNum bool
}

func tokenize(v string) []token {
	var out []token
	var cur strings.Builder
	kind := 0 // 1 digits, 2 letters
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		if kind == 1 {
			n, _ := strconv.Atoi(cur.String())
			out = append(out, token{num: n, isNum: true})
		} else {
			out = append(out, token{text: strings.ToLower(cur.String())})
		}
		cur.Reset()
	}
	for _, r := range v {
		k := 0
		switch {
		case unicode.IsDigit(r):
			k = 1
		case unicode.IsLetter(r):
			k = 2
		}
		if k == 0 || k != kind {
			flush()
		}
		kind = k
		if k != 0 {
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// CompareVersions orders version strings such as 2.4.41, 8.2p1, 1.3.5e and
// 2022.83: numbers compare numerically, letters alphabetically, and a
// version that is a prefix of another is lower (8.2 < 8.2p1 < 8.3).
func CompareVersions(a, b string) int {
	ta, tb := tokenize(a), tokenize(b)
	for i := 0; i < len(ta) && i < len(tb); i++ {
		x, y := ta[i], tb[i]
		switch {
		case x.isNum && y.isNum:
			if x.num != y.num {
				if x.num < y.num {
					return -1
				}
				return 1
			}
		case !x.isNum && !y.isNum:
			if c := strings.Compare(x.text, y.text); c != 0 {
				return c
			}
		case x.isNum: // a number after the same prefix sorts above a letter
			return 1
		default:
			return -1
		}
	}
	switch {
	case len(ta) < len(tb):
		return -1
	case len(ta) > len(tb):
		return 1
	}
	return 0
}

// hasVersionPrefix reports whether version starts with base, token by token
// (8.2p1 starts with 8.2; 8.20 does not).
func hasVersionPrefix(version, base string) bool {
	tv, tb := tokenize(version), tokenize(base)
	if len(tb) == 0 || len(tv) < len(tb) {
		return false
	}
	for i := range tb {
		if tv[i] != tb[i] {
			return false
		}
	}
	return true
}
