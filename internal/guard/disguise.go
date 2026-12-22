package guard

import (
	"bytes"
	"compress/gzip"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"html"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Data can be written in endless ways, but every way has to be undone by
// whoever receives it. views undoes the reversible ones, in any order and
// nested, so the rules look at what the data is and not at how it is spelled.

const (
	maxViews     = 160
	maxViewBytes = 1 << 20
	maxLayers    = 5
)

var (
	hexRun     = regexp.MustCompile(`(?:[0-9A-Fa-f]{2}){6,}`)
	hexSpaced  = regexp.MustCompile(`(?:(?:0x|\\x|%)?[0-9A-Fa-f]{2}[-:, ._]){7,}(?:0x|\\x|%)?[0-9A-Fa-f]{2}`)
	base64Run  = regexp.MustCompile(`[A-Za-z0-9+/_\-]{10,}={0,2}`)
	base32Run  = regexp.MustCompile(`(?i)[A-Z2-7]{16,}={0,6}`)
	percentHex = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	escaped    = regexp.MustCompile(`\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[0-7]{3})`)
	buried     = regexp.MustCompile(`[\x20-\x7e\n]{20,}`)
	notHex     = regexp.MustCompile(`0x|\\x|[^0-9A-Fa-f]`)
	zeroWidth  = regexp.MustCompile("[\u00AD\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\U000E0000-\U000E007F]")
)

// lookalikes maps letters of other alphabets that people cannot tell from
// Latin ones.
var lookalikes = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ӏ': 'l', 'м': 'm', 'т': 't', 'к': 'k', 'в': 'b', 'н': 'h', 'г': 'r',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ο': 'o', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X',
	'ı': 'i', 'ɑ': 'a', 'ɡ': 'g', '⁄': '/', '∕': '/', '։': ':', '․': '.', '‐': '-', '‑': '-', '−': '-',
}

// plain removes invisible characters and turns look-alike and full-width
// letters into the ones they imitate.
func plain(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r >= 0xFF01 && r <= 0xFF5E {
			return r - 0xFEE0
		}
		if l, ok := lookalikes[r]; ok {
			return l
		}
		return r
	}, zeroWidth.ReplaceAllString(s, ""))
}

// mostlyText keeps decoded data that reads as text.
func mostlyText(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	good := 0
	for _, c := range b {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			good++
		}
	}
	return good*100 >= len(b)*88
}

func unzip(b []byte) []byte {
	if len(b) < 18 || b[0] != 0x1f || b[1] != 0x8b {
		return nil
	}
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	out, _ := io.ReadAll(io.LimitReader(r, maxViewBytes/4))
	return out
}

// unescape reads \x41, \u0041 and \101.
func unescape(s string) string {
	return escaped.ReplaceAllStringFunc(s, func(m string) string {
		base, digits := 8, m[1:]
		if m[1] == 'x' || m[1] == 'u' {
			base, digits = 16, m[2:]
		}
		n, err := strconv.ParseUint(digits, base, 32)
		if err != nil || n > unicode.MaxRune {
			return m
		}
		return string(rune(n))
	})
}

func decodeRun(run string) [][]byte {
	out := [][]byte{}
	keep := func(b []byte, err error) {
		if err != nil {
			return
		}
		if z := unzip(b); z != nil {
			b = z
		}
		if mostlyText(b) {
			out = append(out, b)
			return
		}
		// Text can be buried in other data, such as a picture.
		out = append(out, buried.FindAll(b, 4)...)
	}
	core := strings.TrimRight(run, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		// A run may begin with characters that are not part of the data, such
		// as a path separator, so each alignment is tried.
		for skip := 0; skip < 4 && len(core)-skip >= 10; skip++ {
			part := core[skip:]
			if len(part)%4 == 1 {
				part = part[:len(part)-1]
			}
			keep(enc.DecodeString(part))
		}
		if !strings.ContainsAny(core, "+/-_") {
			break
		}
	}
	return out
}

// views returns text and every readable form it decodes to.
func views(text string) []string {
	if len(text) > maxInspect {
		text = text[:maxInspect]
	}
	out, seen, total := []string{text}, map[string]bool{text: true}, len(text)
	add := func(s string) {
		if len(s) >= 4 && !seen[s] && len(out) < maxViews && total+len(s) <= maxViewBytes+maxInspect {
			seen[s] = true
			total += len(s)
			out = append(out, s)
		}
	}
	for from, layer := 0, 0; layer < maxLayers && from < len(out); layer++ {
		level := out[from:]
		from = len(out)
		for _, s := range level {
			add(plain(s))
			if percentHex.MatchString(s) {
				if p, err := url.PathUnescape(s); err == nil {
					add(p)
				} else {
					add(percentHex.ReplaceAllStringFunc(s, func(m string) string {
						b, _ := hex.DecodeString(m[1:])
						return string(b)
					}))
				}
			}
			if strings.Contains(s, "&#") || strings.Contains(s, "&amp;") {
				add(html.UnescapeString(s))
			}
			if strings.Contains(s, `\`) {
				add(unescape(s))
			}
			for _, m := range hexRun.FindAllString(s, 64) {
				if b, err := hex.DecodeString(m); err == nil && mostlyText(b) {
					add(string(b))
				}
			}
			for _, m := range hexSpaced.FindAllString(s, 32) {
				digits := notHex.ReplaceAllString(m, "")
				if b, err := hex.DecodeString(digits[:len(digits)&^1]); err == nil && mostlyText(b) {
					add(string(b))
				}
			}
			for _, m := range base64Run.FindAllString(s, 200) {
				for _, b := range decodeRun(m) {
					add(string(b))
				}
			}
			for _, m := range base32Run.FindAllString(s, 32) {
				core := strings.ToUpper(strings.TrimRight(m, "="))
				if b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(core[:len(core)&^7]); err == nil && mostlyText(b) {
					add(string(b))
				}
			}
		}
	}
	return out
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// squeeze drops everything but letters and digits, which undoes splitting a
// value over labels, words or separators.
func squeeze(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s)
}
