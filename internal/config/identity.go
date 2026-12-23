package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"easy_proxies/internal/ssuri"
)

func stableNodeKey(uri string) string {
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return ""
	}
	lower := strings.ToLower(uri)

	if strings.HasPrefix(lower, "ss://") || strings.HasPrefix(lower, "shadowsocks://") {
		if key, ok := canonicalShadowsocksKey(uri); ok {
			return key
		}
	}

	if strings.HasPrefix(lower, "vmess://") && !strings.Contains(uri, "@") {
		return canonicalVMessJSONKey(uri)
	}

	return canonicalURLNodeKey(uri)
}

func canonicalShadowsocksKey(uri string) (string, bool) {
	parsed, err := ssuri.Parse(uri)
	if err != nil || parsed.Server == "" || parsed.Port < 1 || parsed.Port > 65535 {
		return "", false
	}
	host := strings.ToLower(strings.Trim(strings.TrimSpace(parsed.Server), "[]"))
	method := strings.ToLower(strings.TrimSpace(parsed.Method))
	u := url.URL{
		Scheme: "ss",
		User:   url.UserPassword(method, parsed.Password),
		Host:   net.JoinHostPort(host, strconv.Itoa(parsed.Port)),
	}
	if len(parsed.Query) > 0 {
		clean := make(url.Values, len(parsed.Query))
		for k, vals := range parsed.Query {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "" || lk == "remarks" || lk == "group" {
				continue
			}
			var kept []string
			for _, v := range vals {
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				if lk == "plugin" {
					v = canonicalPluginSpec(v)
				}
				kept = append(kept, v)
			}
			if len(kept) == 0 {
				continue
			}
			sort.Strings(kept)
			clean[lk] = kept
		}
		u.RawQuery = clean.Encode()
	}
	return u.String(), true
}

func canonicalPluginSpec(raw string) string {
	parts := strings.Split(raw, ";")
	if len(parts) <= 1 {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	name := strings.ToLower(strings.TrimSpace(parts[0]))
	opts := make([]string, 0, len(parts)-1)
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		opts = append(opts, part)
	}
	sort.Strings(opts)
	if len(opts) == 0 {
		return name
	}
	return name + ";" + strings.Join(opts, ";")
}

func canonicalVMessJSONKey(uri string) string {
	trimmed := uri
	if idx := strings.Index(trimmed, "#"); idx != -1 {
		trimmed = strings.TrimSpace(trimmed[:idx])
	}
	sep := strings.Index(trimmed, "://")
	if sep < 0 {
		return trimmed
	}
	payload := strings.TrimSpace(trimmed[sep+3:])
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err := encoding.DecodeString(payload)
		if err != nil {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal(decoded, &raw); err != nil || len(raw) == 0 {
			continue
		}
		normalized := normalizeVMessFields(raw)
		canonical, err := json.Marshal(normalized)
		if err == nil {
			return "vmess://" + base64.RawURLEncoding.EncodeToString(canonical)
		}
	}
	return trimmed
}

func normalizeVMessFields(raw map[string]any) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "" || key == "ps" || key == "remarks" || key == "v" {
			continue
		}
		val := vmessValueString(v)
		if val == "" {
			continue
		}
		switch key {
		case "add", "net", "type", "tls", "scy", "sni", "host", "fp", "alpn":
			val = strings.ToLower(val)
		}
		// Drop explicit defaults so equivalent VMess configs share one identity.
		if (key == "aid" && val == "0") ||
			(key == "scy" && val == "auto") ||
			(key == "type" && val == "none") ||
			(key == "tls" && val == "none") ||
			(key == "net" && val == "tcp") {
			continue
		}
		out[key] = val
	}
	if _, hasPort := out["port"]; !hasPort {
		out["port"] = "443"
	}
	return out
}

func vmessValueString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func canonicalURLNodeKey(uri string) string {
	u, err := url.Parse(uri)
	if err != nil {
		if idx := strings.LastIndex(uri, "#"); idx != -1 {
			return strings.TrimSpace(uri[:idx])
		}
		return uri
	}
	scheme := canonicalScheme(u.Scheme)
	u.Scheme = scheme
	u.Fragment = ""

	if host := strings.ToLower(strings.TrimSpace(u.Hostname())); host != "" {
		port := strings.TrimSpace(u.Port())
		if port == "" {
			port = defaultPortForScheme(scheme)
		}
		if port != "" {
			u.Host = net.JoinHostPort(host, port)
		} else {
			u.Host = host
		}
	}

	if u.RawQuery != "" {
		q := u.Query()
		clean := make(url.Values, len(q))
		for k, vals := range q {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "" || lk == "remarks" {
				continue
			}
			var kept []string
			for _, v := range vals {
				v = strings.TrimSpace(v)
				if v != "" {
					kept = append(kept, v)
				}
			}
			if len(kept) == 0 {
				continue
			}
			sort.Strings(kept)
			clean[lk] = kept
		}
		u.RawQuery = clean.Encode()
	}
	return u.String()
}

func canonicalScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "hy2":
		return "hysteria2"
	case "shadowsocks":
		return "ss"
	case "socks5h", "socks":
		return "socks5"
	default:
		return strings.ToLower(strings.TrimSpace(scheme))
	}
}

func defaultPortForScheme(scheme string) string {
	switch scheme {
	case "vless", "trojan", "vmess", "hysteria2", "tuic", "anytls", "https":
		return "443"
	case "socks5":
		return "1080"
	case "http":
		return "8080"
	default:
		return ""
	}
}

// DedupeNodesByKey removes nodes with identical canonical protocol and transport parameters.
func DedupeNodesByKey(nodes []NodeConfig) ([]NodeConfig, int) {
	return dedupeNodesByKey(nodes)
}
