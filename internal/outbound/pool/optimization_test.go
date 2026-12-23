package pool

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"easy_proxies/internal/ipmeta"
	"easy_proxies/internal/monitor"
	"easy_proxies/internal/routing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type tcpDialOutbound struct {
	*sessionTestOutbound
	addr string
}

func (o *tcpDialOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", o.addr)
}

func startScriptedHTTPServer(t *testing.T, handler func(conn net.Conn, attempt int32)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var count atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := count.Add(1)
			go func(c net.Conn, idx int32) {
				defer c.Close()
				handler(c, idx)
			}(conn, n)
		}
	}()
	return ln.Addr().String()
}

func TestTwoStepStabilityProbeRejectsFlakyAndHijackedNodes(t *testing.T) {
	flakyAddr := startScriptedHTTPServer(t, func(conn net.Conn, attempt int32) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		if attempt == 1 {
			_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
		}
		// Second connection drops immediately to simulate an unstable proxy.
	})

	hijackAddr := startScriptedHTTPServer(t, func(conn net.Conn, _ int32) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 302 Found\r\nLocation: http://captive.local/\r\nContent-Length: 0\r\n\r\n")
	})

	stableAddr := startScriptedHTTPServer(t, func(conn net.Conn, _ int32) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
	})

	mgr, err := monitor.NewManager(monitor.Config{ProbeTarget: "http://probe.local/generate_204"})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()

	p := newSessionTestPool(nil)
	p.options.ProbeVerifyCount = 2

	runCase := func(tag, addr string) error {
		entry := mgr.Register(monitor.NodeInfo{Tag: tag})
		member := &memberState{
			tag:      tag,
			outbound: &tcpDialOutbound{sessionTestOutbound: newSessionTestOutbound(tag), addr: addr},
			entry:    entry,
			shared:   &sharedMemberState{},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := p.probeMemberWithPath(ctx, member, M.ParseSocksaddr("probe.local:80"), "probe.local", "/generate_204", false, false)
		return err
	}

	// Cold-start first connection (180ms) followed by fast warmed keep-alive second connection.
	coldStartAddr := startScriptedHTTPServer(t, func(conn net.Conn, attempt int32) {
		reader := bufio.NewReader(conn)
		for i := 0; i < 2; i++ {
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}
			_ = req.Body.Close()
			if attempt == 1 {
				time.Sleep(180 * time.Millisecond)
				_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
				return
			}
			if i == 0 {
				_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
			} else {
				_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			}
		}
	})

	if err := runCase("cold-start", coldStartAddr); err != nil {
		t.Fatalf("cold-start node failed two-step stability probe: %v", err)
	}
	for _, snap := range mgr.Snapshot() {
		if snap.Tag == "cold-start" && snap.LastLatencyMs > 80 {
			t.Fatalf("cold-start first-connect delay distorted steady latency: got %dms, want <=80ms", snap.LastLatencyMs)
		}
	}

	if err := runCase("flaky", flakyAddr); err == nil {
		t.Fatal("flaky node passed two-step stability probe")
	}
	if err := runCase("hijack", hijackAddr); err == nil {
		t.Fatal("302-hijacked node passed strict 204 probe")
	}
	if err := runCase("stable", stableAddr); err != nil {
		t.Fatalf("stable node failed two-step stability probe: %v", err)
	}
	for _, snap := range mgr.Snapshot() {
		if snap.Tag == "stable" && snap.QualityScore <= 0 {
			t.Fatalf("stable node missing quality score: %+v", snap)
		}
	}
}

func TestTrackedConnDetectsLazyDialFirstByteDrop(t *testing.T) {
	dropAddr := startScriptedHTTPServer(t, func(conn net.Conn, _ int32) {
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		// Drop without sending any response bytes (lazy-dial broken tunnel).
	})

	okAddr := startScriptedHTTPServer(t, func(conn net.Conn, _ int32) {
		buf := make([]byte, 32)
		_, _ = conn.Read(buf)
		_, _ = io.WriteString(conn, "PONG")
	})

	mgr, _ := monitor.NewManager(monitor.Config{})
	defer mgr.Stop()

	dropOut := &tcpDialOutbound{sessionTestOutbound: newSessionTestOutbound("drop"), addr: dropAddr}
	okOut := &tcpDialOutbound{sessionTestOutbound: newSessionTestOutbound("ok"), addr: okAddr}
	p := newSessionTestPool(nil, dropOut.sessionTestOutbound, okOut.sessionTestOutbound)
	p.members[0].outbound = dropOut
	p.members[1].outbound = okOut
	for _, m := range p.members {
		m.entry = mgr.Register(monitor.NodeInfo{Tag: m.tag})
		m.entry.MarkInitialCheckDone(true)
		m.shared.attachEntry(m.entry)
	}

	conn, err := p.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("target.test:80"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "PING")
	buf := make([]byte, 16)
	_, readErr := conn.Read(buf)
	_ = conn.Close()
	if readErr == nil {
		t.Fatal("expected EOF from dropping server")
	}
	if p.members[0].shared.failures == 0 {
		t.Fatal("lazy-dial first-byte drop was not recorded as a node failure")
	}

	conn2, err := p.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("target.test:80"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn2, "PING")
	n, err := conn2.Read(buf)
	_ = conn2.Close()
	if err != nil || string(buf[:n]) != "PONG" {
		t.Fatalf("healthy tunnel read = %q, %v", string(buf[:n]), err)
	}
	if p.members[1].entry.QualityScore() <= 0 {
		t.Fatal("healthy tunnel first-byte RTT did not update quality score")
	}
}

func TestOptimalRandomSelectionDeduplicatesExitsAndSupportsAnyCountry(t *testing.T) {
	mgr, _ := monitor.NewManager(monitor.Config{})
	defer mgr.Stop()

	specs := []struct {
		tag     string
		exitIP  string
		iso     string
		rtt1    time.Duration
		rtt2    time.Duration
		failing bool
	}{
		{"nl-best-1", "10.0.1.1", "NL", 40 * time.Millisecond, 42 * time.Millisecond, false},
		{"nl-dup-slow", "10.0.1.1", "NL", 180 * time.Millisecond, 190 * time.Millisecond, false},
		{"nl-best-2", "10.0.1.2", "NL", 55 * time.Millisecond, 60 * time.Millisecond, false},
		{"nl-slow-junk", "10.0.1.3", "NL", 1900 * time.Millisecond, 2100 * time.Millisecond, false},
		{"us-fast-1", "10.0.2.1", "US", 65 * time.Millisecond, 70 * time.Millisecond, false},
		{"us-fast-2", "10.0.2.2", "US", 80 * time.Millisecond, 85 * time.Millisecond, false},
		{"us-fast-3", "10.0.2.3", "US", 90 * time.Millisecond, 95 * time.Millisecond, false},
		{"us-fast-4", "10.0.2.4", "US", 95 * time.Millisecond, 100 * time.Millisecond, false},
		{"us-slow-1", "10.0.2.5", "US", 1800 * time.Millisecond, 1900 * time.Millisecond, false},
		{"us-slow-2", "10.0.2.6", "US", 2200 * time.Millisecond, 2400 * time.Millisecond, false},
	}

	outs := make([]*sessionTestOutbound, len(specs))
	for i, s := range specs {
		outs[i] = newSessionTestOutbound(s.tag)
	}
	p := newSessionTestPool(nil, outs...)
	p.mode = modeRandom
	p.options.Mode = modeRandom

	for i, s := range specs {
		entry := mgr.Register(monitor.NodeInfo{Tag: s.tag})
		entry.MarkInitialCheckDone(true)
		entry.RecordProbeStability(s.rtt1, s.rtt2)
		entry.SetExit(ipmeta.Location{IP: s.exitIP, ISO: s.iso})
		p.members[i].entry = entry
		p.members[i].shared.attachEntry(entry)
	}

	// Global random picks only optimal-tier unique-exit primaries (never dup or slow junk).
	picked := map[string]int{}
	for range 80 {
		m, err := p.pickMemberFiltered(N.NetworkTCP, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		picked[m.tag]++
	}
	if picked["nl-dup-slow"] > 0 {
		t.Fatalf("same-exit slow duplicate was selected while primary was healthy: %v", picked)
	}
	if picked["nl-slow-junk"] > 0 || picked["us-slow-1"] > 0 || picked["us-slow-2"] > 0 {
		t.Fatalf("slow junk node leaked into optimal random tier: %v", picked)
	}

	// Global _fast_ and country _fast_nl_ select optimal random exits without pinning.
	fastGlobal := map[string]int{}
	ctxFast := routing.WithSession(context.Background(), "account._fast_")
	for range 30 {
		tag, err := sessionTestDialTag(ctxFast, p)
		if err != nil {
			t.Fatalf("dial _fast_ failed: %v", err)
		}
		fastGlobal[tag]++
	}
	if fastGlobal["nl-dup-slow"] > 0 || fastGlobal["nl-slow-junk"] > 0 || fastGlobal["us-slow-1"] > 0 {
		t.Fatalf("_fast_ selected non-optimal node: %v", fastGlobal)
	}

	// Any ISO country code via session suffix (_fast_nl_) picks optimal random NL nodes.
	nlCounts := map[string]int{}
	ctxNL := routing.WithSession(context.Background(), "account._fast_nl_")
	for range 40 {
		tag, err := sessionTestDialTag(ctxNL, p)
		if err != nil {
			t.Fatalf("dial _fast_nl_ failed: %v", err)
		}
		nlCounts[tag]++
	}
	if nlCounts["nl-dup-slow"] > 0 {
		t.Fatalf("country random picked same-exit duplicate: %v", nlCounts)
	}
	if nlCounts["nl-best-1"] == 0 || nlCounts["nl-best-2"] == 0 {
		t.Fatalf("country random did not distribute across best NL exits: %v", nlCounts)
	}
	for tag := range nlCounts {
		if !strings.HasPrefix(tag, "nl-") {
			t.Fatalf("country _nl_ routed to non-NL node %s", tag)
		}
	}

	// If primary for 10.0.1.1 fails/blacklists, the same-exit backup automatically takes over.
	p.members[0].shared.manualBlacklist(time.Hour)
	ctxNLBest := routing.WithSession(context.Background(), "account._fast1_nl_")
	tag, err := sessionTestDialTag(ctxNLBest, p)
	if err != nil || tag != "nl-best-2" {
		t.Fatalf("after primary ban, _fast1_nl_ = %q, %v (want nl-best-2)", tag, err)
	}
	p.members[2].shared.manualBlacklist(time.Hour)
	tag, err = sessionTestDialTag(ctxNLBest, p)
	if err != nil || tag != "nl-dup-slow" {
		t.Fatalf("same-exit backup did not take over when primaries were banned: got %q, %v", tag, err)
	}

	// Lightweight DialRegionContext also supports arbitrary ISO alpha-2 country codes.
	conn, err := p.DialRegionContext(context.Background(), "us", N.NetworkTCP, M.ParseSocksaddr("example.test:443"))
	if err != nil {
		t.Fatalf("DialRegionContext(us) failed: %v", err)
	}
	gotTag := conn.LocalAddr().String()
	_ = conn.Close()
	if !strings.HasPrefix(gotTag, "us-fast-") {
		t.Fatalf("DialRegionContext(us) picked %q, want optimal us-fast-*", gotTag)
	}
	if got := fmt.Sprint(p.sessionStore.List()); got != "[]" {
		t.Fatalf("country random routes must not create sticky bindings: %s", got)
	}
}
