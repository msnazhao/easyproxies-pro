package routing

import "strings"

type FastestRoute struct {
	Enabled        bool
	Country        string
	LowestAbuseISP bool
	Random         bool
}

func isLowerCountryCode(code string) bool {
	return len(code) == 2 && code[0] >= 'a' && code[0] <= 'z' && code[1] >= 'a' && code[1] <= 'z'
}

func ParseFastestRoute(key string) FastestRoute {
	separator := strings.LastIndexByte(key, '.')
	if separator < 0 {
		return FastestRoute{}
	}
	id := key[separator+1:]
	switch id {
	case "_fast1_":
		return FastestRoute{Enabled: true}
	case "_fast1_isp_":
		return FastestRoute{Enabled: true, LowestAbuseISP: true}
	case "_fast_":
		return FastestRoute{Enabled: true, Random: true}
	}
	if len(id) == len("_fast1_us_") && strings.HasPrefix(id, "_fast1_") && strings.HasSuffix(id, "_") {
		code := id[7:9]
		if isLowerCountryCode(code) {
			return FastestRoute{Enabled: true, Country: strings.ToUpper(code)}
		}
	}
	if len(id) == len("_fast_us_") && strings.HasPrefix(id, "_fast_") && strings.HasSuffix(id, "_") {
		code := id[6:8]
		if isLowerCountryCode(code) {
			return FastestRoute{Enabled: true, Country: strings.ToUpper(code), Random: true}
		}
	}
	if len(id) == len("_us_") && id[0] == '_' && id[3] == '_' {
		code := id[1:3]
		if isLowerCountryCode(code) {
			return FastestRoute{Enabled: true, Country: strings.ToUpper(code), Random: true}
		}
	}
	return FastestRoute{}
}
