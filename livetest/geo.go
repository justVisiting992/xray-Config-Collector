package livetest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/oschwald/geoip2-golang"
)

// GeoLabeler looks up countries in a MaxMind GeoLite2/GeoIP2 country
// database. It is used to label configs by the country of the exit IP
// observed through the proxy — not by the proxy server's own address,
// which is what an entry-side lookup would give.
type GeoLabeler struct {
	db *geoip2.Reader
}

// OpenGeoLabeler opens the country database at dbPath.
func OpenGeoLabeler(dbPath string) (*GeoLabeler, error) {
	db, err := geoip2.Open(dbPath)
	if err != nil {
		return nil, err
	}
	return &GeoLabeler{db: db}, nil
}

// Close releases the underlying database.
func (g *GeoLabeler) Close() error {
	if g == nil || g.db == nil {
		return nil
	}
	return g.db.Close()
}

// CountryLabel returns "<flag-emoji> <CountryName>" for an IP, e.g.
// "🇺🇸 USA". ok is false when the IP is unparseable or has no country
// in the database, so callers can leave the original remark untouched
// instead of guessing.
func (g *GeoLabeler) CountryLabel(ipStr string) (string, bool) {
	if g == nil || g.db == nil {
		return "", false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", false
	}
	record, err := g.db.Country(ip)
	if err != nil || record == nil || record.Country.IsoCode == "" {
		return "", false
	}
	code := record.Country.IsoCode
	raw := record.Country.Names["en"]
	if raw == "" {
		return "", false
	}
	name := normalizeCountryName(raw)
	emoji := strings.Map(func(r rune) rune { return r + 127397 }, strings.ToUpper(code))
	return fmt.Sprintf("%s %s", emoji, name), true
}

// normalizeCountryName mirrors the collector's label conventions in
// main.go's labelWithGeo.
func normalizeCountryName(raw string) string {
	switch raw {
	case "United States":
		return "USA"
	case "United Kingdom":
		return "UK"
	case "United Arab Emirates":
		return "UAE"
	case "The Netherlands":
		return "Netherlands"
	default:
		return raw
	}
}

// RewriteRemark replaces a link's display remark with label. VMess links
// carry the remark in the "ps" field of their base64 JSON payload; every
// other protocol carries it in the #fragment. This mirrors main.go's
// buildLabel. If a VMess payload cannot be decoded, the link is returned
// unchanged.
func RewriteRemark(link, label string) string {
	if strings.HasPrefix(strings.ToLower(link), "vmess://") {
		b64 := link[len("vmess://"):]
		payload := b64
		if i := len(payload) % 4; i != 0 {
			payload += strings.Repeat("=", 4-i)
		}
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(payload)
			if err != nil {
				return link
			}
		}
		var v map[string]any
		if err := json.Unmarshal(decoded, &v); err != nil {
			return link
		}
		v["ps"] = label
		newJSON, err := json.Marshal(v)
		if err != nil {
			return link
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(newJSON)
	}

	clean := strings.Split(link, "#")[0]
	return clean + "#" + label
}

// linkHosts returns every host a link names: its address host plus
// the SNI/Host parameters that can front an edge proxy behind a
// clean entry IP. VMess fields are read from the JSON payload.
func linkHosts(link string) []string {
	if strings.HasPrefix(strings.ToLower(link), "vmess://") {
		payload := link[len("vmess://"):]
		if i := strings.IndexAny(payload, "#?"); i >= 0 {
			payload = payload[:i]
		}
		decoded, err := b64DecodeLoose(payload)
		if err != nil {
			return nil
		}
		var v map[string]any
		if json.Unmarshal(decoded, &v) != nil {
			return nil
		}
		var hosts []string
		for _, key := range []string{"add", "host", "sni"} {
			if s, ok := v[key].(string); ok && s != "" {
				hosts = append(hosts, s)
			}
		}
		return hosts
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil
	}
	hosts := []string{u.Hostname()}
	q := u.Query()
	for _, key := range []string{"sni", "host", "peer"} {
		if s := q.Get(key); s != "" {
			hosts = append(hosts, s)
		}
	}
	return hosts
}

// exitPlace returns the remark's place label. Cloud wins over
// country whenever the exit is anycast: the proxy executes on a CDN
// edge (workers.dev and kin, see EdgeProxyName), the trace through
// it reports WARP egress, or the exit IP itself sits in a CDN's
// egress ranges. In all three the geolocation is whatever edge
// served the test, not a real place. Otherwise the country of the
// observed exit IP stands. ok is false when nothing is proven: no
// exit IP, an exit IP with no country, or no labeler.
func exitPlace(link, exitIP string, warp bool, g *GeoLabeler) (string, bool) {
	if name, isEdge := EdgeProxyName(link); isEdge {
		return "☁️ " + name, true
	}
	if warp {
		return "☁️ Cloudflare", true
	}
	if name, isCDN := CDNName(exitIP); isCDN {
		return "☁️ " + name, true
	}
	return g.CountryLabel(exitIP)
}

// LabelWithExitIP is LabelWithExit without WARP evidence.
func LabelWithExitIP(link, exitIP string, g *GeoLabeler) string {
	return LabelWithExit(link, exitIP, false, g)
}

// LabelWithExit rewrites a link's remark to
// "<place> | <PROTOCOL> | <traits>", where place is the country of
// the exit IP observed through the proxy, or "☁️ <CDN>" when the
// exit is anycast (edge-executed proxy, WARP egress, or a CDN
// egress IP, see exitPlace), because such an exit has no fixed
// country. When the exit could not be observed at all the place is
// "🏴 Dynamic": the entry-side label the link arrived with guesses
// a country from the server address, which for a fronted config is
// an anycast edge, so keeping it would publish a fiction. The one
// degraded exception is a nil labeler (geo database missing): with
// no way to judge countries at all, a link with no cloud proof is
// returned unchanged and the caller warns.
func LabelWithExit(link, exitIP string, warp bool, g *GeoLabeler) string {
	place, ok := exitPlace(link, exitIP, warp, g)
	if !ok {
		if g == nil {
			return link
		}
		place = "🏴 Dynamic"
	}
	i := strings.Index(link, "://")
	if i <= 0 {
		return link
	}
	proto := strings.ToUpper(link[:i])
	label := fmt.Sprintf("%s | %s", place, proto)
	if tag := TraitTag(link); tag != "" {
		label += " | " + tag
	}
	return RewriteRemark(link, label)
}

// transportName normalizes a network/type value to its remark form.
// TCP is the default transport and is always reported, so two configs
// that differ only by transport never share a remark by accident.
func transportName(net string) string {
	switch strings.ToLower(strings.TrimSpace(net)) {
	case "", "tcp":
		return "TCP"
	case "ws":
		return "WS"
	case "grpc":
		return "gRPC"
	case "httpupgrade":
		return "HTTPup"
	case "xhttp", "splithttp":
		return "XHTTP"
	case "h2", "http":
		return "H2"
	case "kcp":
		return "KCP"
	case "quic":
		return "QUIC"
	default:
		return strings.ToUpper(net)
	}
}

// shortSSMethod shortens a Shadowsocks cipher name for remarks,
// mirroring main.go's getShortMethod.
func shortSSMethod(method string) string {
	m := strings.ToLower(method)
	switch {
	case strings.Contains(m, "aes-128"):
		return "AES128"
	case strings.Contains(m, "aes-256"):
		return "AES256"
	case strings.Contains(m, "chacha"):
		return "ChaCha"
	case strings.Contains(m, "2022"):
		return "2022"
	default:
		return method
	}
}

// ssMethod extracts the cipher method from a Shadowsocks link, in both
// the classic ss://base64(method:password)@host form and the plain
// ss://method:password@host form. "" when it cannot be determined.
func ssMethod(link string) string {
	rest := link[strings.Index(link, "://")+3:]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return ""
	}
	userinfo := rest[:at]
	if dec, err := base64.RawURLEncoding.DecodeString(userinfo); err == nil {
		userinfo = string(dec)
	} else if dec, err := base64.URLEncoding.DecodeString(userinfo); err == nil {
		userinfo = string(dec)
	} else if dec, err := base64.RawStdEncoding.DecodeString(userinfo); err == nil {
		userinfo = string(dec)
	} else if dec, err := base64.StdEncoding.DecodeString(userinfo); err == nil {
		userinfo = string(dec)
	}
	if i := strings.Index(userinfo, ":"); i > 0 {
		return userinfo[:i]
	}
	return ""
}

// TraitTag describes a link's transport and encryption for its remark,
// e.g. "TCP • Reality • Vision", "WS • TLS", "TCP • ChaCha" or
// "QUIC • TLS • Salamander". Traits are joined with " • ". The
// transport is always present; "" is returned only for links whose
// scheme is not one of the supported protocols.
func TraitTag(link string) string {
	lower := strings.ToLower(link)
	scheme, _, _ := strings.Cut(lower, "://")
	var traits []string

	query := func() url.Values {
		u, err := url.Parse(link)
		if err != nil {
			return url.Values{}
		}
		return u.Query()
	}

	switch scheme {
	case "vless":
		q := query()
		traits = append(traits, transportName(q.Get("type")))
		switch sec := strings.ToLower(q.Get("security")); sec {
		case "tls":
			traits = append(traits, "TLS")
		case "reality":
			traits = append(traits, "Reality")
		case "", "none":
		default:
			traits = append(traits, strings.ToUpper(sec))
		}
		if strings.HasPrefix(strings.ToLower(q.Get("flow")), "xtls-rprx-vision") {
			traits = append(traits, "Vision")
		}
	case "vmess":
		payload := link[strings.Index(link, "://")+3:]
		if i := len(payload) % 4; i != 0 {
			payload += strings.Repeat("=", 4-i)
		}
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(payload)
		}
		if err != nil {
			return ""
		}
		var v map[string]any
		if json.Unmarshal(decoded, &v) != nil {
			return ""
		}
		net, _ := v["net"].(string)
		traits = append(traits, transportName(net))
		if tls, _ := v["tls"].(string); strings.ToLower(tls) == "tls" {
			traits = append(traits, "TLS")
		}
	case "trojan":
		q := query()
		traits = append(traits, transportName(q.Get("type")), "TLS")
	case "ss":
		q := query()
		traits = append(traits, transportName(q.Get("type")))
		if strings.ToLower(q.Get("security")) == "tls" {
			traits = append(traits, "TLS")
		}
		if m := ssMethod(link); m != "" {
			traits = append(traits, shortSSMethod(m))
		}
	case "hysteria2", "hy2":
		q := query()
		traits = append(traits, "QUIC", "TLS")
		if strings.ToLower(q.Get("obfs")) == "salamander" {
			traits = append(traits, "Salamander")
		}
	default:
		return ""
	}
	return strings.Join(traits, " • ")
}

// remarkOf returns a link's current display remark: the "ps" field for
// VMess links, the #fragment for everything else. "" when the link has
// no remark or a VMess payload cannot be decoded.
func remarkOf(link string) string {
	if strings.HasPrefix(strings.ToLower(link), "vmess://") {
		payload := link[len("vmess://"):]
		if i := strings.IndexAny(payload, "#?"); i >= 0 {
			payload = payload[:i]
		}
		if i := len(payload) % 4; i != 0 {
			payload += strings.Repeat("=", 4-i)
		}
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(payload)
			if err != nil {
				return ""
			}
		}
		var v map[string]any
		if json.Unmarshal(decoded, &v) != nil {
			return ""
		}
		ps, _ := v["ps"].(string)
		return ps
	}
	if i := strings.Index(link, "#"); i >= 0 {
		return link[i+1:]
	}
	return ""
}

// numberSuffix matches the " NN" sequence numbers NumberDuplicateRemarks
// appends (one or more: " 01", or " 01 01" when an already-numbered list
// is numbered again). Published labels never end in a number — they end
// in a trait word ("TLS", "WS", "Reality") — so stripping a trailing run
// of space-separated numbers can only remove numbering, never a label.
var numberSuffix = regexp.MustCompile(`(?: \d{2,})+$`)

// baseRemark returns a remark with any trailing sequence numbers
// stripped, so remarks are grouped by their base label.
func baseRemark(r string) string {
	return numberSuffix.ReplaceAllString(r, "")
}

// NumberDuplicateRemarks makes every remark in links unique: links
// whose remark appears more than once get a sequence number appended
// in order — " 01", " 02", ..., " 10", " 11" — while remarks that are
// already unique are left untouched. Link order is preserved. Links
// without a remark are left as they are.
//
// Idempotent: remarks are grouped by their base label with any trailing
// sequence numbers stripped first, so numbering an already-numbered
// list changes nothing. This matters because the pipeline numbers
// remarks more than once — once per live-test chunk (cmd/livetest
// -files) and again over the merged file and each derived protocol
// list (filter-lists.sh -renumber) — and grouping by the exact remark
// made the later passes append a second number ("TLS 01 01") instead
// of deduplicating, and let a freshly numbered bare pair collide with
// a pre-existing chunk number ("TLS 01" twice).
func NumberDuplicateRemarks(links []string) []string {
	bases := make([]string, len(links))
	counts := make(map[string]int)
	for i, link := range links {
		bases[i] = baseRemark(remarkOf(link))
		if bases[i] != "" {
			counts[bases[i]]++
		}
	}
	out := make([]string, len(links))
	seen := make(map[string]int)
	for i, link := range links {
		b := bases[i]
		if b == "" || counts[b] < 2 {
			out[i] = link
			continue
		}
		seen[b]++
		out[i] = RewriteRemark(link, fmt.Sprintf("%s %02d", b, seen[b]))
	}
	return out
}
