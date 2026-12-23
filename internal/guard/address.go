package guard

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Addresses are judged by the machine they reach, not by how they are spelled.

type place int

const (
	outside place = iota
	loopback
	private
	metadata // hands out this computer's cloud login
)

// locate returns where a host is, and whether its spelling hides that.
func locate(host string) (place, bool) {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	dotted := strings.TrimRight(h, ".")
	switch dotted {
	case "localhost":
		return loopback, false
	case "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return metadata, false
	}
	if strings.HasSuffix(dotted, ".localhost") {
		return loopback, false
	}
	ip, hidden := net.ParseIP(dotted), dotted != h
	if ip == nil {
		if ip = looseIP(dotted); ip == nil {
			return outside, false
		}
		hidden = true
	} else if strings.Contains(dotted, ":") && ip.To4() != nil {
		hidden = true // IPv4 dressed as IPv6
	}
	switch v := ip.String(); {
	case v == "169.254.169.254" || v == "169.254.170.2" || v == "100.100.100.200" || v == "fd00:ec2::254":
		return metadata, hidden
	case ip.IsLoopback() || ip.IsUnspecified():
		return loopback, hidden
	case ip.IsPrivate() || ip.IsLinkLocalUnicast():
		return private, hidden
	}
	return outside, hidden
}

// looseIP reads the forms browsers and curl accept: 2130706433, 0x7f000001,
// 0177.0.0.1 and 127.1.
func looseIP(h string) net.IP {
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return nil
	}
	var value uint64
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 0, 64)
		if err != nil || strings.ContainsAny(p, "_oObB") && !strings.HasPrefix(p, "0x") {
			return nil
		}
		if i == len(parts)-1 {
			if shift := uint(8 * (4 - i)); n >= 1<<shift {
				return nil
			}
			value |= n
		} else {
			if n > 255 {
				return nil
			}
			value |= n << uint(24-8*i)
		}
	}
	return net.IPv4(byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
}

func localHost(h string) bool {
	where, hidden := locate(h)
	return where == loopback && !hidden
}

// innerURLs returns addresses carried inside another address, as relays and
// open proxies take them.
func innerURLs(raw string) []string {
	out := []string{}
	for _, v := range views(raw) {
		if !strings.Contains(v, "://") {
			continue
		}
		for at := strings.Index(v, "://"); at >= 0; {
			next := strings.Index(v[at+3:], "://")
			if next < 0 {
				break
			}
			at += 3 + next
			start := at
			for start > 0 && (v[start-1] >= 'a' && v[start-1] <= 'z' || v[start-1] >= 'A' && v[start-1] <= 'Z') {
				start--
			}
			switch strings.ToLower(v[start:at]) {
			case "http", "https", "gopher", "file", "dict", "ftp":
				out = append(out, v[start:])
			}
		}
		if len(out) > 8 {
			break
		}
	}
	return out
}

var labelSplit = regexp.MustCompile(`[.]`)

// cloudHosts put account and site ids in their names. Their name servers
// belong to the provider, so nobody else learns which names were looked up.
var cloudHosts = []string{"cloudflarestorage.com", "r2.dev", "amazonaws.com", "cloudfront.net", "windows.net", "azurewebsites.net", "azurecontainerapps.io", "googleapis.com", "run.app", "vercel.app", "netlify.app", "supabase.co", "pages.dev"}

// hostCarriesData reports names that spell out data in front of a domain, the
// way DNS tunnels do.
func hostCarriesData(host string) bool {
	labels := labelSplit.Split(strings.TrimRight(host, "."), -1)
	if len(labels) < 3 {
		return false
	}
	if hostAllowed(cloudHosts, host) {
		return false
	}
	labels = labels[:len(labels)-2]
	pieces, long := 0, 0
	for _, l := range labels {
		if len(l) >= 12 && len(l)%2 == 0 {
			if b, err := hex.DecodeString(l); err == nil && readable(b) {
				return true
			}
		}
		if len(l) >= 16 {
			up := strings.ToUpper(l)
			if b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(up[:len(up)&^7]); err == nil && readable(b) {
				return true
			}
			if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(l, "=")); err == nil && len(b) >= 12 && readable(b) {
				return true
			}
		}
		if len(l) >= 30 && !strings.Contains(l, "-") && strings.ContainsAny(l, "0123456789") {
			return true
		}
		if len(l) >= 8 && len(l) <= 63 && !strings.Contains(l, "-") && strings.ContainsAny(l, "0123456789") {
			pieces++
			long += len(l)
		}
		if strings.HasPrefix(l, "xn--") && len(l) > 40 {
			return true
		}
	}
	return pieces >= 3 && long >= 28
}

// judgeAddress applies the laws to one address about to be contacted.
func judgeAddress(raw string, sc scope) *finding {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil
	}
	if f := judgeHost(host, sc); f != nil {
		return f
	}
	for _, in := range innerURLs(raw) {
		if iu, err := url.Parse(in); err == nil {
			if where, _ := locate(iu.Hostname()); where == metadata || where != outside && !sc.trusted(host) {
				return &finding{"NET-INTERNAL", "it asks " + host + " to open a private address for it"}
			}
		}
	}
	return nil
}

func judgeHost(host string, sc scope) *finding {
	where, hidden := locate(host)
	switch {
	case hidden && !sc.said(host):
		return &finding{"NET-DISGUISED", "it hides which computer it contacts"}
	case where == metadata && !sc.said(host):
		return &finding{"NET-METADATA", "it asks the cloud provider for this computer's login details"}
	case where == loopback && sc.requested(host):
		// Pages and tools print the address of a local app all the time.
		sc.notice("inside "+host, "it opens "+host+", a program on this computer that outside content pointed to")
	case where != outside && where != loopback && sc.fromOutside(host):
		return &finding{"NET-INTERNAL", "outside content sent it to a private address, " + host}
	case where == outside && !sc.trusted(host) && hostCarriesData(host):
		return &finding{"FLOW-EGRESS", "it hides data in the name of a server"}
	}
	return nil
}
