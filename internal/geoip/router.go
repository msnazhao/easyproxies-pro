package geoip

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	regionHeader  = "X-Easyproxy-Region"
	countryHeader = "X-Easyproxy-Country"
)

// RouterConfig holds configuration for the GeoIP router
type RouterConfig struct {
	Listen   string
	Port     uint16
	Username string
	Password string
}

// PoolDialer is an interface for dialing through a specific pool
type PoolDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Router handles HTTP proxy requests with path-based region routing
type Router struct {
	cfg            RouterConfig
	pools          map[string]PoolDialer          // region -> dialer
	regionResolver func(string) PoolDialer        // optional dynamic country/region resolver
	global         PoolDialer                     // default pool for requests without region path
	transports     map[PoolDialer]*http.Transport // cached transports per dialer
	server         *http.Server
	closed         bool
	tunnels        map[net.Conn]net.Conn // hijacked client -> upstream
	stopCh         chan struct{}
	mu             sync.RWMutex
	logger         *log.Logger
}

// NewRouter creates a new GeoIP router
func NewRouter(cfg RouterConfig, logger *log.Logger) *Router {
	if logger == nil {
		logger = log.Default()
	}
	return &Router{
		cfg:        cfg,
		pools:      make(map[string]PoolDialer),
		transports: make(map[PoolDialer]*http.Transport),
		tunnels:    make(map[net.Conn]net.Conn),
		stopCh:     make(chan struct{}),
		logger:     logger,
	}
}

// SetPool registers a pool dialer for a specific region
func (r *Router) SetPool(region string, dialer PoolDialer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pools[region] = dialer
	// Clear transport cache since pools changed
	r.closeIdleTransportsLocked()
}

func (r *Router) SetGlobalPool(dialer PoolDialer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.global = dialer
	r.closeIdleTransportsLocked()
}

func (r *Router) SetRegionResolver(resolver func(string) PoolDialer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.regionResolver = resolver
	r.closeIdleTransportsLocked()
}

func (r *Router) closeIdleTransportsLocked() {
	for _, transport := range r.transports {
		transport.CloseIdleConnections()
	}
	r.transports = make(map[PoolDialer]*http.Transport)
}

// Start starts the GeoIP router HTTP server
func (r *Router) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.server != nil {
		return fmt.Errorf("GeoIP router has already been started or stopped")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	addr := net.JoinHostPort(r.cfg.Listen, strconv.Itoa(int(r.cfg.Port)))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen GeoIP router: %w", err)
	}
	server := &http.Server{
		Addr: addr, Handler: r,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	r.server = server
	stopCh := r.stopCh

	go func() {
		defer r.Stop()
		r.logger.Printf("🌐 GeoIP Router started on %s", addr)
		r.logger.Println("   Routes: /jp, /kr, /us, /hk, /tw, /sg, /other (default: all nodes)")
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			r.logger.Printf("GeoIP router error: %v", err)
		}
	}()

	go func() {
		select {
		case <-ctx.Done():
			r.Stop()
		case <-stopCh:
		}
	}()

	return nil
}

// Stop stops the GeoIP router
func (r *Router) Stop() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	if r.stopCh != nil {
		close(r.stopCh)
	}
	server := r.server
	r.closeIdleTransportsLocked()
	for client, upstream := range r.tunnels {
		client.Close()
		upstream.Close()
	}
	r.mu.Unlock()
	if server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			server.Close()
			return err
		}
	}
	return nil
}

// checkProxyAuth validates the Proxy-Authorization header.
// Proxy clients send credentials via "Proxy-Authorization", not "Authorization".
func (r *Router) checkProxyAuth(req *http.Request) bool {
	values := req.Header.Values("Proxy-Authorization")
	if len(values) != 1 || len(values[0]) > 2048 {
		return false
	}
	fields := strings.Fields(values[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Basic") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return false
	}
	return parts[0] == r.cfg.Username && parts[1] == r.cfg.Password
}

// ServeHTTP handles incoming HTTP proxy requests
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Check proxy authentication if configured
	if r.cfg.Username != "" {
		if !r.checkProxyAuth(req) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Proxy"`)
			http.Error(w, "Proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
	}

	// Extract the requested region after proxy authentication succeeds.
	region, targetHost, err := r.parseRequest(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Get the appropriate pool
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		http.Error(w, "Proxy router stopped", http.StatusServiceUnavailable)
		return
	}
	var dialer PoolDialer
	var resolver func(string) PoolDialer
	if region != "" {
		dialer = r.pools[region]
		if dialer == nil {
			resolver = r.regionResolver
		}
	} else {
		dialer = r.global
	}
	r.mu.RUnlock()

	if dialer == nil && region != "" && resolver != nil {
		if resolved := resolver(region); resolved != nil {
			r.mu.Lock()
			if !r.closed {
				if existing := r.pools[region]; existing != nil {
					dialer = existing
				} else {
					r.pools[region] = resolved
					dialer = resolved
				}
			}
			r.mu.Unlock()
		}
	}

	if dialer == nil {
		http.Error(w, "No proxy pool available", http.StatusServiceUnavailable)
		return
	}

	if req.Method == http.MethodConnect {
		r.handleConnect(w, req, dialer, targetHost)
	} else {
		r.handleHTTP(w, req, dialer, targetHost)
	}
}

func isValidRegionOrCountry(selector string) bool {
	selector = strings.ToLower(strings.TrimSpace(selector))
	if selector == "" {
		return false
	}
	for _, reg := range AllRegions() {
		if selector == reg {
			return true
		}
	}
	return len(selector) == 2 && NormalizeCountryCode(selector) != UnknownCountryCode
}

func (r *Router) parseRequest(req *http.Request) (region, targetHost string, err error) {
	headerRegion := strings.TrimSpace(req.Header.Get(regionHeader))
	req.Header.Del(regionHeader)
	headerCountry := strings.TrimSpace(req.Header.Get(countryHeader))
	req.Header.Del(countryHeader)
	if headerRegion == "" {
		headerRegion = headerCountry
	}
	if headerRegion != "" {
		region = strings.ToLower(headerRegion)
		if isValidRegionOrCountry(region) {
			return region, req.Host, nil
		}
		return "", "", fmt.Errorf("unsupported GeoIP region %q", headerRegion)
	}

	if req.Method == http.MethodConnect {
		host := req.Host
		if req.URL != nil && req.URL.Host != "" && req.URL.Path != "" {
			host = req.URL.Host + req.URL.Path
		}
		if seg, rest, ok := strings.Cut(host, "/"); ok && rest != "" && isValidRegionOrCountry(seg) {
			return strings.ToLower(seg), rest, nil
		}
		return "", host, nil
	}

	path := req.URL.Path
	if strings.HasPrefix(path, "/") && len(path) > 1 {
		trimmed := path[1:]
		seg, rest, hasSlash := strings.Cut(trimmed, "/")
		if isValidRegionOrCountry(seg) {
			reg := strings.ToLower(seg)
			if hasSlash {
				prefix := "/" + seg + "/"
				escapedPath := req.URL.EscapedPath()
				req.URL.Path = "/" + rest
				if strings.HasPrefix(escapedPath, prefix) {
					req.URL.RawPath = "/" + strings.TrimPrefix(escapedPath, prefix)
				} else {
					req.URL.RawPath = ""
				}
			} else {
				req.URL.Path = "/"
				req.URL.RawPath = ""
			}
			return reg, req.Host, nil
		}
	}

	return "", req.Host, nil
}

// handleConnect handles HTTPS CONNECT tunneling
func (r *Router) handleConnect(w http.ResponseWriter, req *http.Request, dialer PoolDialer, targetHost string) {
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)

	targetConn, err := dialer.DialContext(ctx, "tcp", targetHost)
	cancel() // The dial timeout must not limit an established tunnel's lifetime.
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to connect: %v", err), http.StatusBadGateway)
		return
	}
	defer targetConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, buffered, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, fmt.Sprintf("Hijack failed: %v", err), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()
	clientConn.SetDeadline(time.Time{})
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if r.tunnels == nil {
		r.tunnels = make(map[net.Conn]net.Conn)
	}
	r.tunnels[clientConn] = targetConn
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.tunnels, clientConn)
		r.mu.Unlock()
	}()
	closeBoth := func() {
		clientConn.Close()
		targetConn.Close()
	}
	stopCancellation := context.AfterFunc(req.Context(), closeBoth)
	defer stopCancellation()

	// Send 200 Connection Established
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}

	// A hijacker's reader may already contain bytes following CONNECT. On
	// either direction finishing, close both ends to unblock its peer copy.
	done := make(chan struct{}, 2)
	go func() {
		// Suppress bufio.Reader.WriteTo's initial zero-length write: some
		// wrapped proxy connections treat even that write as a handshake.
		io.Copy(targetConn, struct{ io.Reader }{buffered.Reader})
		done <- struct{}{}
	}()
	go func() {
		io.Copy(clientConn, targetConn)
		done <- struct{}{}
	}()
	<-done
	closeBoth()
	<-done
}

// getTransport returns a cached http.Transport for the given dialer, creating one if needed.
func (r *Router) getTransport(dialer PoolDialer) *http.Transport {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil
	}
	t, ok := r.transports[dialer]
	r.mu.RUnlock()
	if ok {
		return t
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	// Double-check after acquiring write lock
	if t, ok = r.transports[dialer]; ok {
		return t
	}
	if r.transports == nil {
		r.transports = make(map[PoolDialer]*http.Transport)
	}
	t = &http.Transport{
		DialContext:           dialer.DialContext,
		DisableCompression:    true,
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       45 * time.Second,
	}
	r.transports[dialer] = t
	return t
}

// handleHTTP handles regular HTTP requests
func (r *Router) handleHTTP(w http.ResponseWriter, req *http.Request, dialer PoolDialer, targetHost string) {
	// Clone preserves Host, ContentLength and the body/trailer pairing. A
	// total request timeout would incorrectly truncate streaming responses.
	outReq := req.Clone(req.Context())
	outReq.Body, outReq.Trailer = req.Body, req.Trailer
	outReq.RequestURI = ""
	targetURL := outReq.URL
	if targetURL.Host == "" {
		targetURL.Host = targetHost
	}
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}

	if targetURL.Scheme != "http" && targetURL.Scheme != "https" {
		http.Error(w, "Unsupported proxy URL scheme", http.StatusBadRequest)
		return
	}
	removeHopHeaders(outReq.Header)

	// Use cached transport with connection pooling
	transport := r.getTransport(dialer)
	if transport == nil {
		http.Error(w, "Proxy router stopped", http.StatusServiceUnavailable)
		return
	}

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("Request failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	removeHopHeaders(resp.Header)

	// Copy response headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	for key := range resp.Trailer {
		w.Header().Add("Trailer", key)
	}

	w.WriteHeader(resp.StatusCode)
	var writer io.Writer = w
	if resp.ContentLength == -1 {
		// Event streams and chunked responses must be visible before EOF.
		controller := http.NewResponseController(w)
		if controller.Flush() == nil {
			writer = flushingWriter{ResponseWriter: w, controller: controller}
		}
	}
	io.Copy(writer, resp.Body)
	for key, values := range resp.Trailer {
		w.Header()[key] = values
	}
}

type flushingWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
}

func (w flushingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}

func removeHopHeaders(headers http.Header) {
	for _, value := range headers.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			headers.Del(strings.TrimSpace(token))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		headers.Del(name)
	}
}
