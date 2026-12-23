package geoip

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRequestUsesRegionHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/jp/path", nil)
	req.Header.Set(regionHeader, "US")

	region, target, err := (&Router{}).parseRequest(req)
	if err != nil {
		t.Fatalf("parseRequest() error = %v", err)
	}
	if region != RegionUS {
		t.Fatalf("region = %q, want %q", region, RegionUS)
	}
	if target != "example.com" {
		t.Fatalf("target = %q, want %q", target, "example.com")
	}
	if got := req.URL.Path; got != "/jp/path" {
		t.Fatalf("path = %q, want header selection to preserve it", got)
	}
	if got := req.Header.Get(regionHeader); got != "" {
		t.Fatalf("region header was not removed: %q", got)
	}
}

func TestParseRequestRejectsInvalidRegionHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	req.Header.Set(regionHeader, "invalid")

	_, _, err := (&Router{}).parseRequest(req)
	if err == nil {
		t.Fatal("parseRequest() error = nil, want invalid region rejection")
	}
	if got := req.Header.Get(regionHeader); got != "" {
		t.Fatalf("region header was not removed: %q", got)
	}
}

func TestRegionWithoutPoolDoesNotFallBackToGlobal(t *testing.T) {
	router := NewRouter(RouterConfig{}, nil)
	defer router.Stop()
	router.SetGlobalPool(&pointerDialer{dial: func(_ context.Context, _, _ string) (net.Conn, error) {
		t.Fatal("region request escaped into global pool")
		return nil, nil
	}})
	req := httptest.NewRequest(http.MethodGet, "http://example.test/us/path", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", w.Code)
	}
}

func TestParseRequestFallsBackToRegionalConnectAuthority(t *testing.T) {
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
		"CONNECT jp/example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
	)))
	if err != nil {
		t.Fatalf("ReadRequest() error = %v", err)
	}

	region, target, err := (&Router{}).parseRequest(req)
	if err != nil {
		t.Fatalf("parseRequest() error = %v", err)
	}
	if region != RegionJP {
		t.Fatalf("region = %q, want %q", region, RegionJP)
	}
	if target != "example.com:443" {
		t.Fatalf("target = %q, want %q", target, "example.com:443")
	}
}

func TestRouterSupportsAnyISOCountryCodeWithResolver(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/nl/check", nil)
	region, target, err := (&Router{}).parseRequest(req)
	if err != nil || region != "nl" || target != "example.com" || req.URL.Path != "/check" {
		t.Fatalf("parseRequest(/nl/check) = region=%q target=%q path=%q err=%v", region, target, req.URL.Path, err)
	}

	hdrReq := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	hdrReq.Header.Set(countryHeader, "CA")
	region, _, err = (&Router{}).parseRequest(hdrReq)
	if err != nil || region != "ca" || hdrReq.Header.Get(countryHeader) != "" {
		t.Fatalf("parseRequest(X-Easyproxy-Country: CA) = region=%q err=%v", region, err)
	}

	router := NewRouter(RouterConfig{}, nil)
	defer router.Stop()
	var resolved string
	router.SetRegionResolver(func(sel string) PoolDialer {
		resolved = sel
		return &pointerDialer{dial: (&net.Dialer{}).DialContext}
	})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, upstream.URL+"/nl/", nil))
	if rec.Code != http.StatusOK || resolved != "nl" {
		t.Fatalf("resolved=%q code=%d", resolved, rec.Code)
	}
}
