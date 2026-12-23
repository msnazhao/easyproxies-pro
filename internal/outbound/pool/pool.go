package pool

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"easy_proxies/internal/monitor"
	"easy_proxies/internal/routing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	singlog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	// Type is the outbound type name exposed to sing-box.
	Type = "pool"
	// Tag is the default outbound tag used by builder.
	Tag = "proxy-pool"

	modeSequential = "sequential"
	modeRandom     = "random"
	modeBalance    = "balance"
	modeLatency    = "latency"
)

// Options controls pool outbound behaviour.
type Options struct {
	Mode              string
	Members           []string
	FailureThreshold  int
	BlacklistDuration time.Duration
	// TransientCooldown is how long a member is parked after a transient failure
	// (timeout / connection reset / 503). Defaults to 60s when <= 0.
	TransientCooldown time.Duration
	// RateLimitCooldown is the cooldown applied on HTTP 429. Quota windows are
	// usually much longer than a network blip, so this is tuned separately.
	// Falls back to the effective TransientCooldown when <= 0.
	RateLimitCooldown time.Duration
	// RetryEnabled toggles automatic fail-over on dial failure.
	RetryEnabled bool
	// BlacklistFailedPin blacklists a node immediately when a named session's
	// pinned dial fails on a permanent fault, instead of waiting for the
	// failure threshold. nil means enabled (the default).
	BlacklistFailedPin *bool
	// RetryAttempts is the maximum total dial attempts (including the first).
	// Multi-member pools pick a different member per retry; single-member pools retry the same member.
	RetryAttempts int
	Metadata      map[string]MemberMeta
	// Sticky pins each client (by source IP) to a single member, only
	// re-selecting when the pinned member becomes unavailable. Pool/hybrid entry only.
	Sticky bool
	// SessionRouting enables explicit named sessions supplied by the inbound.
	// Unnamed requests retain the pool's normal scheduling behaviour.
	SessionRouting bool
	Region         string // Non-empty: only nodes whose measured exit is in this region.
	// SecondaryView marks auxiliary pool instances (GeoIP/sticky/hybrid views)
	// that share monitor entries registered by the primary pool without re-registering.
	SecondaryView bool
	// ProbeVerifyCount sets consecutive independent connections required to pass a
	// health probe. Values <= 1 perform a single probe (used by single-conn fixtures).
	ProbeVerifyCount int
}

// MemberMeta carries optional descriptive information for monitoring UI.
type MemberMeta struct {
	Identity      string // Stable opaque node identity, independent of its tag/name.
	Name          string
	URI           string
	Mode          string
	ListenAddress string
	Port          uint16
	Region        string // GeoIP region code: "jp", "kr", "us", "hk", "tw", "other"
	Country       string // Full country name from GeoIP
	EntryCountry  string
	EntryISO      string
}

// Register wires the pool outbound into the registry.
func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, Type, newPool)
}

type memberState struct {
	outbound adapter.Outbound
	tag      string
	entry    *monitor.EntryHandle
	shared   *sharedMemberState
}

type poolOutbound struct {
	outbound.Adapter
	ctx            context.Context
	cancel         context.CancelFunc
	logger         singlog.ContextLogger
	manager        adapter.OutboundManager
	options        Options
	mode           string
	members        []*memberState
	membersByID    map[string][]*memberState
	membersByTag   map[string]*memberState
	mu             sync.RWMutex
	rrCounter      atomic.Uint32
	monitor        *monitor.Manager
	candidatesPool sync.Pool
	sticky         bool
	stickyMu       sync.Mutex        // protects stickyMap
	stickyMap      map[string]string // sticky key (client source IP) -> member tag
	sessionStore   *routing.Store
	exitLookupCh   chan exitLookupTask
	exitLookupOnce sync.Once
}

func newPool(ctx context.Context, _ adapter.Router, logger singlog.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if len(options.Members) == 0 {
		return nil, E.New("pool requires at least one member")
	}
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return nil, E.New("missing outbound manager in context")
	}
	monitorMgr := monitor.FromContext(ctx)
	normalized := normalizeOptions(options)
	memberCount := len(normalized.Members)
	ctx, cancel := context.WithCancel(ctx)
	p := &poolOutbound{
		Adapter: outbound.NewAdapter(Type, tag, []string{N.NetworkTCP, N.NetworkUDP}, normalized.Members),
		ctx:     ctx,
		cancel:  cancel,
		logger:  logger,
		manager: manager,
		options: normalized,
		mode:    normalized.Mode,
		monitor: monitorMgr,
		sticky:  normalized.Sticky,
		candidatesPool: sync.Pool{
			New: func() any {
				return make([]*memberState, 0, memberCount)
			},
		},
	}
	if p.sticky {
		p.stickyMap = make(map[string]string)
	}
	if normalized.SessionRouting {
		p.sessionStore = routing.StoreFromContext(ctx)
		if p.sessionStore == nil {
			p.sessionStore = routing.NewStore(0, 0)
		}
	}

	// Register nodes immediately if monitor is available (primary pool only)
	if monitorMgr != nil && !normalized.SecondaryView {
		if memberCount > 1 {
			logger.Info("registering ", memberCount, " nodes to monitor")
		}
		registeredCount := 0
		for _, memberTag := range normalized.Members {
			// Acquire shared state for this node identity (creates if not exists)
			state := acquireSharedState(p.sharedStateKey(memberTag))

			meta := normalized.Metadata[memberTag]
			info := monitor.NodeInfo{
				Tag:           memberTag,
				Name:          meta.Name,
				URI:           meta.URI,
				Mode:          meta.Mode,
				ListenAddress: meta.ListenAddress,
				Port:          meta.Port,
				Region:        meta.Region,
				Country:       meta.Country,
				EntryCountry:  meta.EntryCountry,
				EntryISO:      meta.EntryISO,
			}
			entry := monitorMgr.Register(info)
			if entry != nil {
				// Attach entry to shared state so all pool instances share it
				state.attachEntry(entry)
				registeredCount++
				// Set probe, release, and blacklist functions immediately
				entry.SetRelease(state.forceRelease)
				entry.SetBlacklistFn(state.manualBlacklist)
				if probeFn := p.makeProbeByTagFunc(memberTag); probeFn != nil {
					entry.SetProbe(probeFn)
				} else {
					// Without a probe target, allow scheduling as soon as the
					// listener starts. No measured health result is recorded.
					entry.MarkInitialCheckDone(true)
				}
			} else {
				logger.Warn("failed to register node: ", memberTag)
			}
		}
		if memberCount > 1 {
			logger.Info("registered ", registeredCount, " nodes to monitor")
		}
	} else if monitorMgr == nil && !normalized.SecondaryView {
		logger.Warn("monitor manager is nil, skipping node registration")
	}

	// Register this pool outbound in the dialer registry for GeoIP router
	registerDialer(tag, p)

	return p, nil
}

func (p *poolOutbound) sharedStateKey(tag string) string {
	if id := p.options.Metadata[tag].Identity; id != "" {
		return id
	}
	return tag
}

func normalizeOptions(options Options) Options {
	if options.FailureThreshold <= 0 {
		options.FailureThreshold = 3
	}
	if options.BlacklistDuration <= 0 {
		options.BlacklistDuration = 24 * time.Hour
	}
	if options.TransientCooldown <= 0 {
		options.TransientCooldown = defaultTransientCooldown
	}
	if options.RateLimitCooldown <= 0 {
		options.RateLimitCooldown = options.TransientCooldown
	}
	if options.RetryAttempts <= 0 {
		options.RetryAttempts = 3
	}
	if options.Metadata == nil {
		options.Metadata = make(map[string]MemberMeta)
	}
	switch strings.ToLower(options.Mode) {
	case modeRandom:
		options.Mode = modeRandom
	case modeBalance:
		options.Mode = modeBalance
	case modeLatency:
		options.Mode = modeLatency
	default:
		options.Mode = modeSequential
	}
	return options
}

func (p *poolOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	p.mu.Lock()
	err := p.initializeMembersLocked()
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if scope != nil {
		scope.Add(p.Close)
	}
	return nil
}

// initializeMembersLocked must be called with p.mu held
func (p *poolOutbound) initializeMembersLocked() error {
	if len(p.members) > 0 {
		return nil // Already initialized
	}

	members := make([]*memberState, 0, len(p.options.Members))
	for _, tag := range p.options.Members {
		detour, loaded := p.manager.Outbound(tag)
		if !loaded {
			return E.New("pool member not found: ", tag)
		}

		// Acquire shared state (creates if not exists, reuses if already created)
		state := acquireSharedState(p.sharedStateKey(tag))

		member := &memberState{
			outbound: detour,
			tag:      tag,
			shared:   state,
			entry:    state.entryHandle(),
		}

		// Primary pool binds probe/release/blacklist callbacks; secondary views
		// reuse the shared state and monitor entry registered by the primary pool.
		if p.monitor != nil && !p.options.SecondaryView {
			entry := member.entry
			if entry == nil {
				meta := p.options.Metadata[tag]
				info := monitor.NodeInfo{
					Tag:           tag,
					Name:          meta.Name,
					URI:           meta.URI,
					Mode:          meta.Mode,
					ListenAddress: meta.ListenAddress,
					Port:          meta.Port,
					Region:        meta.Region,
					Country:       meta.Country,
					EntryCountry:  meta.EntryCountry,
					EntryISO:      meta.EntryISO,
				}
				entry = p.monitor.Register(info)
				if entry != nil {
					state.attachEntry(entry)
					member.entry = entry
				}
			}
			if entry != nil {
				entry.SetRelease(p.makeReleaseFunc(member))
				entry.SetBlacklistFn(state.manualBlacklist)
				p.setMemberProbe(member)
			}
		}
		members = append(members, member)
	}
	p.members = members
	p.indexMembersLocked()
	if !p.options.SecondaryView {
		p.logger.Info("pool initialized with ", len(members), " members")
	}

	return nil
}

type regionContextKey struct{}

func withRegionOverride(ctx context.Context, region string) context.Context {
	return context.WithValue(ctx, regionContextKey{}, region)
}

func regionFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(regionContextKey{}).(string)
	return v
}

func (p *poolOutbound) DialRegionContext(ctx context.Context, region, network string, destination M.Socksaddr) (net.Conn, error) {
	return p.DialContext(withRegionOverride(ctx, region), network, destination)
}

func (p *poolOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	regionFilter := regionFromContext(ctx)
	exitIP := routing.ExitIPFromContext(ctx)
	if exitIP.IsValid() {
		if !p.options.SessionRouting {
			return nil, errExitSessionDisabled
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, exitSessionDialTimeout)
		defer cancel()
	}
	key := routing.SessionFromContext(ctx)
	fastest := routing.ParseFastestRoute(key)
	lease, binding, err := p.acquireSession(ctx, key, fastest)
	if err != nil {
		return nil, err
	}
	if lease != nil {
		defer lease.Release()
	}
	maxAttempts := p.maxAttempts()
	stickyKey := p.stickyKeyFromCtx(ctx)
	if lease != nil {
		stickyKey = ""
	}
	singleMember := len(p.options.Members) <= 1
	var tried map[string]bool
	if (!singleMember || exitIP.IsValid()) && maxAttempts > 1 {
		tried = make(map[string]bool, maxAttempts)
	}
	var lastErr error
	pinned := binding.NodeID
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var member *memberState
		if exitIP.IsValid() {
			member, err = p.pickExitIP(network, tried, exitIP)
		} else if lease != nil {
			member, err = p.pickMemberForSession(network, tried, pinned)
		} else if fastest.Enabled && p.options.SessionRouting {
			member, err = p.pickFastest(network, tried, fastest)
		} else {
			member, err = p.pickMemberForWithRegion(network, tried, stickyKey, "", routing.FastestRoute{}, regionFilter)
		}
		if err != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("%w (after %d attempt(s); last: %v)", err, attempt-1, lastErr)
			}
			return nil, err
		}
		p.incActive(member)
		var conn net.Conn
		dialErr := p.verifyExitForDial(ctx, member, exitIP)
		if dialErr == nil {
			conn, dialErr = member.outbound.DialContext(ctx, network, destination)
		}
		dialErr = checkDialedExit(conn, dialErr, member, exitIP)
		if dialErr != nil {
			p.decActive(member)
			// A caller cancellation is not evidence of an unhealthy upstream.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if lease != nil && pinned != "" && p.memberIdentity(member) == pinned {
				p.recordPinFailure(member, dialErr)
			} else if !errors.Is(dialErr, errExitChanged) {
				p.recordFailure(member, dialErr)
			}
			lastErr = dialErr
			if tried != nil {
				tried[member.tag] = true
			}
			if lease != nil {
				p.dropFailedPin(&pinned, &tried, &maxAttempts, attempt, member, singleMember)
			}
			if attempt < maxAttempts {
				p.logger.Warn("dial via ", member.tag, " failed (attempt ", attempt, "/", maxAttempts, "), retrying: ", dialErr)
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
			break
		}
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			p.decActive(member)
			return nil, err
		}
		if attempt > 1 {
			p.logger.Info("dial succeeded via ", member.tag, " after ", attempt, " attempts")
		}
		p.recordSuccess(member)
		p.enrichExit(member, true)
		p.scheduleExitLookup(member, true)
		if lease != nil && network == N.NetworkTCP {
			meta := p.options.Metadata[member.tag]
			reason := "node_unavailable"
			if lastErr != nil {
				reason = "dial_failed"
			}
			lease.Bind(p.memberIdentity(member), member.tag, meta.Name, reason)
		}
		return p.wrapConn(conn, member), nil
	}
	if lastErr == nil {
		lastErr = E.New("no healthy proxy available")
	}
	return nil, fmt.Errorf("dial failed after %d attempts: %w", maxAttempts, lastErr)
}

func (p *poolOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	exitIP := routing.ExitIPFromContext(ctx)
	if exitIP.IsValid() {
		if !p.options.SessionRouting {
			return nil, errExitSessionDisabled
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, exitSessionDialTimeout)
		defer cancel()
	}
	key := routing.SessionFromContext(ctx)
	fastest := routing.ParseFastestRoute(key)
	lease, binding, err := p.acquireSession(ctx, key, fastest)
	if err != nil {
		return nil, err
	}
	if lease != nil {
		defer lease.Release()
	}
	maxAttempts := p.maxAttempts()
	stickyKey := p.stickyKeyFromCtx(ctx)
	if lease != nil {
		stickyKey = ""
	}
	singleMember := len(p.options.Members) <= 1
	var tried map[string]bool
	if (!singleMember || exitIP.IsValid()) && maxAttempts > 1 {
		tried = make(map[string]bool, maxAttempts)
	}
	var lastErr error
	pinned := binding.NodeID
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var member *memberState
		if exitIP.IsValid() {
			member, err = p.pickExitIP(N.NetworkUDP, tried, exitIP)
		} else if lease != nil {
			// UDP may use the TCP pin if supported, but capability filtering and
			// packet retries must never migrate the primary TCP binding.
			member, err = p.pickMemberForSession(N.NetworkUDP, tried, pinned)
		} else if fastest.Enabled && p.options.SessionRouting {
			member, err = p.pickFastest(N.NetworkUDP, tried, fastest)
		} else {
			member, err = p.pickMemberFiltered(N.NetworkUDP, tried, stickyKey)
		}
		if err != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("%w (after %d attempt(s); last: %v)", err, attempt-1, lastErr)
			}
			return nil, err
		}
		p.incActive(member)
		var conn net.PacketConn
		listenErr := p.verifyExitForDial(ctx, member, exitIP)
		if listenErr == nil {
			conn, listenErr = member.outbound.ListenPacket(ctx, destination)
		}
		listenErr = checkDialedExit(conn, listenErr, member, exitIP)
		if listenErr != nil {
			p.decActive(member)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// The pin is a TCP binding reused opportunistically for UDP, so a
			// packet failure is not evidence that its TCP dial path is dead and
			// must not blacklist the node.
			if !errors.Is(listenErr, errExitChanged) {
				p.recordFailure(member, listenErr)
			}
			lastErr = listenErr
			if tried != nil {
				tried[member.tag] = true
			}
			if lease != nil {
				p.dropFailedPin(&pinned, &tried, &maxAttempts, attempt, member, singleMember)
			}
			if attempt < maxAttempts {
				p.logger.Warn("listen-packet via ", member.tag, " failed (attempt ", attempt, "/", maxAttempts, "), retrying: ", listenErr)
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
			break
		}
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			p.decActive(member)
			return nil, err
		}
		if attempt > 1 {
			p.logger.Info("listen-packet succeeded via ", member.tag, " after ", attempt, " attempts")
		}
		p.recordSuccess(member)
		p.enrichExit(member, true)
		p.scheduleExitLookup(member, true)
		return p.wrapPacketConn(conn, member), nil
	}
	if lastErr == nil {
		lastErr = E.New("no healthy proxy available")
	}
	return nil, fmt.Errorf("listen-packet failed after %d attempts: %w", maxAttempts, lastErr)
}

func (p *poolOutbound) acquireSession(ctx context.Context, key string, fastest routing.FastestRoute) (*routing.Lease, routing.Binding, error) {
	if err := ctx.Err(); err != nil {
		return nil, routing.Binding{}, err
	}
	if !p.options.SessionRouting || key == "" || fastest.Enabled {
		return nil, routing.Binding{}, nil
	}
	p.mu.Lock()
	if p.sessionStore == nil {
		p.sessionStore = routing.NewStore(0, 0)
	}
	store := p.sessionStore
	p.mu.Unlock()
	lease, err := store.Acquire(ctx, key)
	if err != nil {
		return nil, routing.Binding{}, err
	}
	binding, _ := lease.Binding()
	return lease, binding, nil
}

func (p *poolOutbound) memberIdentity(member *memberState) string {
	if identity := p.options.Metadata[member.tag].Identity; identity != "" {
		return identity
	}
	return member.tag
}

// dropFailedPin forgets a named session's pin when the failure came from the
// pinned node itself, and buys the current request one extra selection so a
// healthy pool is not reported as unreachable merely because the stale pin was
// tried first. Later requests start from a fresh selection, and a successful
// re-route commits the new pin through Lease.Bind.
func (p *poolOutbound) dropFailedPin(pinned *string, tried *map[string]bool, maxAttempts *int, attempt int, member *memberState, singleMember bool) {
	if *pinned == "" || p.memberIdentity(member) != *pinned {
		return
	}
	*pinned = ""
	if singleMember {
		// A single-member pool has nothing to re-route to; the binding simply
		// stops being preferred so the next request re-selects.
		return
	}
	if *tried == nil {
		*tried = make(map[string]bool, *maxAttempts+1)
	}
	(*tried)[member.tag] = true
	if *maxAttempts <= attempt {
		*maxAttempts = attempt + 1
	}
}

// maxAttempts returns the configured retry budget (>=1).
func (p *poolOutbound) maxAttempts() int {
	if !p.options.RetryEnabled {
		return 1
	}
	if p.options.RetryAttempts < 1 {
		return 1
	}
	return p.options.RetryAttempts
}

// pickMemberFiltered selects a healthy member, optionally excluding tags in `tried`.
// When `tried` is nil or every healthy member has been tried, falls back to picking
// any healthy member (ensuring single-member pools retry the same node).
func (p *poolOutbound) pickMemberFiltered(network string, tried map[string]bool, stickyKey string) (*memberState, error) {
	return p.pickMemberFor(network, tried, stickyKey, "", routing.FastestRoute{})
}

func (p *poolOutbound) pickMemberForSession(network string, tried map[string]bool, nodeID string) (*memberState, error) {
	return p.pickMemberFor(network, tried, "", nodeID, routing.FastestRoute{})
}

func (p *poolOutbound) pickFastest(network string, tried map[string]bool, fastest routing.FastestRoute) (*memberState, error) {
	return p.pickMemberFor(network, tried, "", "", fastest)
}

func (p *poolOutbound) pickMemberFor(network string, tried map[string]bool, stickyKey, nodeID string, fastest routing.FastestRoute) (*memberState, error) {
	return p.pickMemberForWithRegion(network, tried, stickyKey, nodeID, fastest, "")
}

func (p *poolOutbound) pickMemberForWithRegion(network string, tried map[string]bool, stickyKey, nodeID string, fastest routing.FastestRoute, regionOverride string) (*memberState, error) {
	now := time.Now()
	effectiveRegion := regionOverride
	if effectiveRegion == "" {
		effectiveRegion = p.options.Region
	}

	p.mu.RLock()
	if len(p.members) == 0 {
		p.mu.RUnlock()
		p.mu.Lock()
		if len(p.members) == 0 {
			if err := p.initializeMembersLocked(); err != nil {
				p.mu.Unlock()
				return nil, err
			}
		}
		p.mu.Unlock()
		p.mu.RLock()
	}
	// Most named-session traffic already has a successful pin. Resolve it in
	// O(1) rather than scanning and locking every node in a large pool.
	if nodeID != "" {
		if p.membersByID == nil {
			p.mu.RUnlock()
			p.mu.Lock()
			if p.membersByID == nil {
				p.indexMembersLocked()
			}
			p.mu.Unlock()
			p.mu.RLock()
		}
		nowNano := now.UnixNano()
		for _, member := range p.membersByID[nodeID] {
			if !tried[member.tag] && (network == "" || common.Contains(member.outbound.Network(), network)) &&
				(member.entry == nil || member.entry.AvailableFast(nowNano)) &&
				(effectiveRegion == "" || matchesRegionOrCountry(member.entry, effectiveRegion)) &&
				(member.shared == nil || !member.shared.isBlacklistedFast(now)) {
				p.mu.RUnlock()
				return member, nil
			}
		}
	}
	candidates := p.getCandidateBuffer()
	candidates = p.availableMembersLocked(now, network, effectiveRegion, candidates)
	p.mu.RUnlock()

	if len(candidates) == 0 {
		p.mu.Lock()
		if p.releaseIfAllBlacklistedLocked(now) {
			candidates = p.availableMembersLocked(now, network, effectiveRegion, candidates[:0])
		}
		p.mu.Unlock()
	}
	if fastest.LowestAbuseISP {
		member := selectLowestAbuseISP(candidates, tried)
		p.putCandidateBuffer(candidates)
		if member == nil {
			return nil, E.New("no measured healthy ISP proxy with a known AbuseIPDB score available")
		}
		return member, nil
	}
	if fastest.Enabled {
		filtered := candidates[:0]
		for _, member := range candidates {
			entry := member.entry
			if entry == nil || !entry.Available() || entry.LastLatency() <= 0 {
				continue
			}
			if fastest.Country != "" && (!entry.ExitKnown() || !strings.EqualFold(entry.ExitCountryCode(), fastest.Country)) {
				continue
			}
			filtered = append(filtered, member)
		}
		candidates = filtered
		if len(candidates) == 0 {
			p.putCandidateBuffer(candidates)
			return nil, E.New("no measured healthy proxy available")
		}
	}

	if len(candidates) == 0 {
		p.putCandidateBuffer(candidates)
		return nil, E.New("no healthy proxy available")
	}

	// Filter out members already tried in this request.
	if len(tried) > 0 {
		filtered := candidates[:0]
		for _, m := range candidates {
			if !tried[m.tag] {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) > 0 {
			candidates = filtered
		}
	}

	var member *memberState
	if nodeID != "" {
		for _, candidate := range candidates {
			if p.memberIdentity(candidate) == nodeID {
				member = candidate
				break
			}
		}
	}
	if member == nil {
		if fastest.Enabled {
			if fastest.Random {
				member = p.selectOptimalRandom(candidates)
			} else {
				member = p.selectBestQuality(candidates)
			}
		} else {
			member = p.selectMember(candidates, stickyKey)
		}
	}
	p.putCandidateBuffer(candidates)
	return member, nil
}

func (p *poolOutbound) pickMember(network string) (*memberState, error) {
	now := time.Now()
	candidates := p.getCandidateBuffer()

	p.mu.RLock()
	if len(p.members) == 0 {
		p.mu.RUnlock()
		p.mu.Lock()
		if len(p.members) == 0 {
			if err := p.initializeMembersLocked(); err != nil {
				p.mu.Unlock()
				p.putCandidateBuffer(candidates)
				return nil, err
			}
		}
		p.mu.Unlock()
		p.mu.RLock()
	}
	candidates = p.availableMembersLocked(now, network, p.options.Region, candidates)
	p.mu.RUnlock()

	if len(candidates) == 0 {
		p.mu.Lock()
		if p.releaseIfAllBlacklistedLocked(now) {
			candidates = p.availableMembersLocked(now, network, p.options.Region, candidates)
		}
		p.mu.Unlock()
	}

	if len(candidates) == 0 {
		p.putCandidateBuffer(candidates)
		return nil, E.New("no healthy proxy available")
	}

	member := p.selectMember(candidates, "")
	p.putCandidateBuffer(candidates)
	return member, nil
}

func (p *poolOutbound) availableMembersLocked(now time.Time, network, regionFilter string, buf []*memberState) []*memberState {
	result := buf[:0]
	nowNano := now.UnixNano()
	for _, member := range p.members {
		// Check blacklist via lock-free fast path (auto-clears on expiry when needed)
		if member.shared != nil && member.shared.isBlacklistedFast(now) {
			continue
		}
		if network != "" && !common.Contains(member.outbound.Network(), network) {
			continue
		}
		if member.entry != nil && !member.entry.AvailableFast(nowNano) {
			continue
		}
		if regionFilter != "" && !matchesRegionOrCountry(member.entry, regionFilter) {
			continue
		}
		result = append(result, member)
	}
	return result
}

func (p *poolOutbound) releaseIfAllBlacklistedLocked(now time.Time) bool {
	if len(p.members) == 0 {
		return false
	}
	// Check if all members are blacklisted
	for _, member := range p.members {
		if member.shared == nil || !member.shared.isBlacklisted(now) {
			return false
		}
	}
	// All banned. Clear the permanent blacklists so the pool can recover, but
	// leave members still serving a transient / rate-limit cooldown parked:
	// releasing them would hand the request straight back to a node we know is
	// rate-limited, which is precisely what the cooldown exists to prevent.
	released := 0
	for _, member := range p.members {
		if member.shared != nil && member.shared.releaseIfPermanent(now) {
			released++
		}
	}
	if released == 0 {
		p.logger.Debug("all upstream proxies are on cooldown, leaving them parked")
		return false
	}
	p.logger.Warn("all upstream proxies were blacklisted, released ", released, "/", len(p.members), " for retry; any still on cooldown were left parked")
	return true
}

const stickyFallbackKey = "_global_"

// stickyKeyFromCtx returns the sticky key (client source IP) for this request,
// or "" when stickiness is disabled. Falls back to a shared global key when the
// source address cannot be determined, so such requests still pin together.
func (p *poolOutbound) stickyKeyFromCtx(ctx context.Context) string {
	if !p.sticky {
		return ""
	}
	if md := adapter.ContextFrom(ctx); md != nil && md.Source.IsValid() {
		return md.Source.AddrString()
	}
	return stickyFallbackKey
}

// selectMember picks a member, honouring stickiness when stickyKey is non-empty.
func (p *poolOutbound) selectMember(candidates []*memberState, stickyKey string) *memberState {
	if stickyKey != "" {
		return p.selectSticky(candidates, stickyKey)
	}
	return p.selectByMode(candidates)
}

// selectSticky returns the member pinned to stickyKey if it is still among the
// candidates; otherwise it selects a fresh member (by mode) and pins it. The
// pin is permanent until the member drops out of the candidate set
// (blacklisted/removed), at which point a new member is chosen and pinned.
func (p *poolOutbound) selectSticky(candidates []*memberState, stickyKey string) *memberState {
	p.stickyMu.Lock()
	defer p.stickyMu.Unlock()
	if tag, ok := p.stickyMap[stickyKey]; ok {
		for _, member := range candidates {
			if member.tag == tag {
				return member
			}
		}
		// Pinned member is no longer available: drop the stale pin and re-select.
		delete(p.stickyMap, stickyKey)
	}
	member := p.selectByMode(candidates)
	if member != nil {
		p.stickyMap[stickyKey] = member.tag
	}
	return member
}

func (p *poolOutbound) selectByMode(candidates []*memberState) *memberState {
	switch p.mode {
	case modeRandom:
		return p.selectOptimalRandom(candidates)
	case modeBalance:
		// Snapshot load once, then rotate distinct measured exits among the
		// least-loaded nodes. When measured quality exists, keep only the best
		// node per shared exit; unmeasured fixtures keep full group rotation.
		var minActive int32
		var groups [][]*memberState
		indices := make(map[string]int, len(candidates))
		hasMeasured := false
		for _, member := range candidates {
			if s, _, _ := memberScore(member); s > 0 {
				hasMeasured = true
				break
			}
		}
		poolCandidates := candidates
		if hasMeasured {
			poolCandidates, _ = dedupeByExitBest(candidates)
		}
		for _, member := range poolCandidates {
			var active int32
			if member.shared != nil {
				active = member.shared.activeCount()
			}
			if len(groups) == 0 || active < minActive {
				minActive = active
				groups = groups[:0]
				clear(indices)
			}
			if active != minActive {
				continue
			}
			key := "node:" + member.tag
			if member.entry != nil {
				if ip := member.entry.ExitIP(); ip != "" {
					key = "ip:" + ip
				}
			}
			index, exists := indices[key]
			if !exists {
				index = len(groups)
				indices[key] = index
				groups = append(groups, nil)
			}
			groups[index] = append(groups[index], member)
		}
		turn := uint64(p.rrCounter.Add(1) - 1)
		groupCount := uint64(len(groups))
		group := groups[turn%groupCount]
		return group[(turn/groupCount)%uint64(len(group))]
	case modeLatency:
		return p.selectBestQuality(candidates)
	default:
		poolCandidates, _ := dedupeByExitBest(candidates)
		idx := int(p.rrCounter.Add(1)-1) % len(poolCandidates)
		return poolCandidates[idx]
	}
}

func selectLowestAbuseISP(candidates []*memberState, tried map[string]bool) *memberState {
	var selected *memberState
	var bestScore int
	var bestLatency time.Duration
	var selectedTried bool
	for _, member := range candidates {
		memberTried := tried[member.tag]
		if selected != nil && !selectedTried && memberTried {
			continue
		}
		score, known := member.entry.ISPAbuseScore()
		if !known || !member.entry.Available() {
			continue
		}
		latency := member.entry.LastLatency()
		if latency <= 0 {
			continue
		}
		// Prefer untried nodes. Once they run out, allow retries of eligible nodes.
		if selected == nil || (selectedTried && !memberTried) ||
			score < bestScore || (score == bestScore && latency < bestLatency) {
			selected, bestScore, bestLatency, selectedTried = member, score, latency, memberTried
		}
	}
	return selected
}

// blacklistFailedPin reports whether a failed session pin blacklists its node
// immediately. Unset options keep the protection enabled.
func (p *poolOutbound) blacklistFailedPin() bool {
	return p.options.BlacklistFailedPin == nil || *p.options.BlacklistFailedPin
}

// failurePolicy snapshots the pool's failure-handling tunables.
func (p *poolOutbound) failurePolicy() failurePolicy {
	return failurePolicy{
		Threshold:         p.options.FailureThreshold,
		BlacklistDuration: p.options.BlacklistDuration,
		TransientCooldown: p.options.TransientCooldown,
		RateLimitCooldown: p.options.RateLimitCooldown,
	}
}

func (p *poolOutbound) recordFailure(member *memberState, cause error) {
	if member.shared == nil {
		p.logger.Warn("proxy ", member.tag, " failure (no shared state): ", cause)
		return
	}
	policy := p.failurePolicy()
	failures, blacklisted, until, kind := member.shared.recordFailure(cause, policy)
	switch {
	case kind == faultRateLimit:
		// Upstream quota exhausted (429): park the node for the rate-limit
		// cooldown, which is typically far longer than a network blip.
		cooldown := policy.cooldownFor(faultRateLimit)
		p.logger.Debug("proxy ", member.tag, " rate-limited (429), cooling down for ", cooldown, " until ", until.Format("15:04:05"), ": ", cause)
		log.Printf("[pool] %s rate-limited (429), cooldown %s until %s: %v", member.tag, cooldown, until.Format("15:04:05"), cause)
	case kind == faultTransient:
		// Transient (timeout / reset / 503): short cooldown, not counted toward
		// the blacklist. The node is retried automatically once it ends.
		cooldown := policy.cooldownFor(faultTransient)
		p.logger.Debug("proxy ", member.tag, " transient failure, cooling down for ", cooldown, " until ", until.Format("15:04:05"), ": ", cause)
		log.Printf("[pool] %s transient failure, cooldown %s until %s: %v", member.tag, cooldown, until.Format("15:04:05"), cause)
	case blacklisted:
		// Report the real remaining span, not the configured duration: an
		// already-running longer ban wins over a fresh one, so `until` can be
		// further out than BlacklistDuration.
		remaining := time.Until(until).Round(time.Second)
		p.logger.Debug("proxy ", member.tag, " blacklisted for ", remaining, ": ", cause)
		log.Printf("⚠️  [pool] %s BLACKLISTED for %s (until %s): %v", member.tag, remaining, until.Format("15:04:05"), cause)
		log.Printf("    To release immediately, use WebUI or: POST /api/nodes/%s/release", member.tag)
	default:
		p.logger.Debug("proxy ", member.tag, " failure ", failures, "/", p.options.FailureThreshold, ": ", cause)
		log.Printf("[pool] %s failure %d/%d: %v", member.tag, failures, p.options.FailureThreshold, cause)
	}
}

// recordPinFailure records a dial failure that came through a named session's
// pinned node. The binding is proven unusable, so a real transport fault
// blacklists that node immediately instead of waiting for the failure
// threshold; a node that only answers 429/timeout keeps its configured
// cooldown, because those say nothing about the rest of the pool and expire on
// their own.
func (p *poolOutbound) recordPinFailure(member *memberState, cause error) {
	if member.shared == nil || !p.blacklistFailedPin() || classifyFailure(cause) != faultPermanent {
		p.recordFailure(member, cause)
		return
	}
	until := member.shared.blacklistNow(cause, p.failurePolicy(), false)
	remaining := time.Until(until).Round(time.Second)
	p.logger.Warn("proxy ", member.tag, " blacklisted for ", remaining, " after a session pin failed to dial: ", cause)
	log.Printf("⚠️  [pool] %s BLACKLISTED for %s (session pin dial failure, until %s): %v", member.tag, remaining, until.Format("15:04:05"), cause)
	log.Printf("    To release immediately, use WebUI or: POST /api/nodes/%s/release", member.tag)
}

func (p *poolOutbound) recordSuccess(member *memberState) {
	if member.shared != nil {
		member.shared.recordSuccess()
	}
}

func (p *poolOutbound) wrapConn(conn net.Conn, member *memberState) net.Conn {
	member.entry.IncActive()
	return &trackedConn{
		Conn:   conn,
		pool:   p,
		member: member,
		dialAt: time.Now(),
		release: func() {
			member.entry.DecActive()
			p.decActive(member)
		},
	}
}

func (p *poolOutbound) wrapPacketConn(conn net.PacketConn, member *memberState) net.PacketConn {
	member.entry.IncActive()
	return &trackedPacketConn{PacketConn: conn, release: func() {
		member.entry.DecActive()
		p.decActive(member)
	}}
}

func (p *poolOutbound) makeReleaseFunc(member *memberState) func() {
	return func() {
		if member.shared != nil {
			member.shared.forceRelease()
		}
	}
}

// upgradeProbeConn upgrades an HTTPS probe to TLS. Verification is strict by
// default; only an explicit skip-cert setting permits untrusted certificates.
func upgradeProbeConn(ctx context.Context, conn net.Conn, host string, useTLS, skipCertVerify bool) (net.Conn, error) {
	if !useTLS {
		return conn, nil
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: skipCertVerify,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// Return the original connection so the caller's deferred Close keeps
		// working; the failed handshake did not take over its lifetime.
		return conn, fmt.Errorf("tls handshake: %w", err)
	}
	return tlsConn, nil
}

const (
	maxProbeHeaderBytes = 64 * 1024
	probeMaxSingleRTT   = 3500 * time.Millisecond
)

var exitLookupGate = make(chan struct{}, 24)
var exitLookupErrors atomic.Int64

// httpProbe validates an HTTP response without reading its body.
func httpProbe(conn net.Conn, host string) (time.Duration, error) {
	return httpProbeContext(context.Background(), conn, host)
}

func httpProbeContext(ctx context.Context, conn net.Conn, host string) (time.Duration, error) {
	return httpProbePathContext(ctx, conn, host, "/generate_204", false)
}

func httpProbePathContext(ctx context.Context, conn net.Conn, host, path string, strict204 bool) (time.Duration, error) {
	reader := bufio.NewReader(io.LimitReader(conn, maxProbeHeaderBytes))
	rtt, _, err := httpProbeRoundTrip(ctx, conn, reader, host, path, strict204, false)
	return rtt, err
}

func httpProbeRoundTrip(ctx context.Context, conn net.Conn, reader *bufio.Reader, host, path string, strict204, keepAlive bool) (time.Duration, bool, error) {
	if path == "" {
		path = "/generate_204"
	}
	connHdr := "close"
	if keepAlive {
		connHdr = "keep-alive"
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: %s\r\nUser-Agent: easy-proxies-health\r\n\r\n", path, host, connHdr)
	now := time.Now()
	writeDeadline := now.Add(4 * time.Second)
	readDeadline := now.Add(8 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok {
		if ctxDeadline.Before(writeDeadline) {
			writeDeadline = ctxDeadline
		}
		if ctxDeadline.Before(readDeadline) {
			readDeadline = ctxDeadline
		}
	}
	_ = conn.SetWriteDeadline(writeDeadline)
	start := time.Now()
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, false, fmt.Errorf("write request: %w", err)
	}
	_ = conn.SetReadDeadline(readDeadline)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, false, fmt.Errorf("read HTTP response: %w", err)
	}
	if strict204 {
		// Standard 204 endpoints must not redirect or return captive/interception pages.
		if is204ProbePath(path) {
			if response.StatusCode != http.StatusNoContent && !(response.StatusCode == http.StatusOK && response.ContentLength == 0) {
				return 0, false, fmt.Errorf("HTTP probe returned unexpected status %d", response.StatusCode)
			}
		} else if response.StatusCode < 200 || response.StatusCode >= 300 {
			return 0, false, fmt.Errorf("HTTP probe returned status %d", response.StatusCode)
		}
	} else if response.StatusCode < 200 || response.StatusCode >= 400 {
		return 0, false, fmt.Errorf("HTTP probe returned status %d", response.StatusCode)
	}
	canReuse := keepAlive && !response.Close && (response.StatusCode == http.StatusNoContent || response.ContentLength == 0)
	return time.Since(start), canReuse, nil
}

func is204ProbePath(path string) bool {
	lower := strings.ToLower(path)
	return strings.Contains(lower, "generate_204") || strings.Contains(lower, "gen_204")
}

func probeHostHeader(host string, dst M.Socksaddr, useTLS bool) string {
	if host == "" {
		return dst.AddrString()
	}
	defaultPort := uint16(80)
	if useTLS {
		defaultPort = 443
	}
	if dst.Port != 0 && dst.Port != defaultPort {
		return net.JoinHostPort(host, fmt.Sprintf("%d", dst.Port))
	}
	return host
}

func isProbeTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return classifyFailure(err) != faultPermanent
}

type probeSample struct {
	connRTT      time.Duration
	httpRTT1     time.Duration
	httpRTT2     time.Duration
	hasKeepAlive bool
}

func (p *poolOutbound) probeOnce(ctx context.Context, member *memberState, destination M.Socksaddr, host, path string, useTLS, skipCertVerify, strict204, sampleKeepAlive bool) (probeSample, bool, error) {
	start := time.Now()
	rawConn, err := member.outbound.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return probeSample{}, false, err
	}
	// AfterFunc closes the socket on cancellation without spawning a blocked watchdog goroutine.
	stopWatchdog := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	defer stopWatchdog()
	defer rawConn.Close()

	conn := rawConn
	if conn, err = upgradeProbeConn(ctx, conn, host, useTLS, skipCertVerify); err != nil {
		return probeSample{}, true, err
	}

	hostHeader := probeHostHeader(host, destination, useTLS)
	reader := bufio.NewReader(io.LimitReader(conn, maxProbeHeaderBytes))
	httpRTT1, canReuse, err := httpProbeRoundTrip(ctx, conn, reader, hostHeader, path, strict204, sampleKeepAlive)
	if err != nil {
		return probeSample{}, false, err
	}
	connRTT := time.Since(start)
	res := probeSample{connRTT: connRTT, httpRTT1: httpRTT1}

	// Sample a second lightweight HTTP round-trip on the already-established TLS
	// tunnel to isolate steady link jitter from DNS and handshake variance.
	if canReuse && ctx.Err() == nil {
		enoughBudget := true
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < 800*time.Millisecond {
			enoughBudget = false
		}
		if enoughBudget {
			if rtt2, _, err2 := httpProbeRoundTrip(ctx, conn, reader, hostHeader, path, strict204, false); err2 == nil && rtt2 > 0 {
				res.httpRTT2 = rtt2
				res.hasKeepAlive = true
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return probeSample{}, false, err
	}
	return res, false, nil
}

func computeSteadyProbeResult(s1, s2 probeSample) (steadyLatency, steadyJitter time.Duration) {
	// Measure pure post-TLS HTTP round-trip TTFB on the warmed second connection
	// so reported latency reflects true 1-RTT forwarding delay instead of 3-4x
	// TCP/TLS/DNS handshake overhead.
	if s2.hasKeepAlive && s2.httpRTT2 > 0 {
		if s2.httpRTT1 > s2.httpRTT2*13/10 {
			steadyLatency = s2.httpRTT2
		} else {
			steadyLatency = (s2.httpRTT1 + s2.httpRTT2) / 2
		}
		diff := s2.httpRTT2 - s2.httpRTT1
		if diff < 0 {
			diff = -diff
		}
		steadyJitter = diff
		return steadyLatency, steadyJitter
	}

	steadyLatency = s2.httpRTT1
	if steadyLatency <= 0 {
		steadyLatency = s2.connRTT
	}
	if s1.httpRTT1 > 0 && s1.httpRTT1 <= steadyLatency*13/10 {
		diff := s1.httpRTT1 - steadyLatency
		if diff < 0 {
			diff = -diff
		}
		steadyJitter = diff
	}
	return steadyLatency, steadyJitter
}

func (p *poolOutbound) probeMember(ctx context.Context, member *memberState, destination M.Socksaddr, host string, useTLS, skipCertVerify bool) (time.Duration, error) {
	return p.probeMemberWithPath(ctx, member, destination, host, "/generate_204", useTLS, skipCertVerify)
}

func (p *poolOutbound) probeMemberWithPath(ctx context.Context, member *memberState, destination M.Socksaddr, host, path string, useTLS, skipCertVerify bool) (time.Duration, error) {
	recordNonTLSError := func(err error) {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		if member.entry != nil {
			member.entry.MarkAvailable(false)
		}
		if member.shared != nil {
			p.recordFailure(member, err)
		} else if member.entry != nil {
			member.entry.RecordFailure(err)
		}
	}
	recordTLSFailure := func(err error, strictHTTPS bool) {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		if useTLS && member.shared != nil && !isProbeTimeoutError(err) {
			if member.entry != nil {
				member.entry.MarkAvailable(false)
			}
			until := member.shared.blacklistNow(err, p.failurePolicy(), strictHTTPS)
			log.Printf("[pool] %s failed HTTPS health check (strict=%v); blacklisted until %s: %v", member.tag, strictHTTPS, until.Format(time.RFC3339), err)
			return
		}
		recordNonTLSError(err)
	}
	handleProbeErr := func(tlsStage bool, err error) (time.Duration, error) {
		if tlsStage {
			recordTLSFailure(err, true)
			return 0, err
		}
		isHTTPStatus := strings.Contains(err.Error(), "HTTP probe returned")
		if isHTTPStatus {
			recordTLSFailure(err, false)
		} else {
			recordNonTLSError(err)
		}
		return 0, err
	}

	verifyCount := p.options.ProbeVerifyCount
	strict204 := verifyCount >= 2

	s1, tlsStage, err := p.probeOnce(ctx, member, destination, host, path, useTLS, skipCertVerify, strict204, false)
	if err != nil {
		return handleProbeErr(tlsStage, err)
	}

	var duration time.Duration
	if verifyCount >= 2 {
		if s1.connRTT > probeMaxSingleRTT {
			slowErr := fmt.Errorf("probe latency too high: %s", s1.connRTT.Round(time.Millisecond))
			recordNonTLSError(slowErr)
			return 0, slowErr
		}
		s2, tlsStage2, err2 := p.probeOnce(ctx, member, destination, host, path, useTLS, skipCertVerify, strict204, true)
		if err2 != nil {
			return handleProbeErr(tlsStage2, fmt.Errorf("stability recheck failed: %w", err2))
		}
		if s2.connRTT > probeMaxSingleRTT {
			slowErr := fmt.Errorf("stability recheck latency too high: %s", s2.connRTT.Round(time.Millisecond))
			recordNonTLSError(slowErr)
			return 0, slowErr
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		steadyLat, steadyJitter := computeSteadyProbeResult(s1, s2)
		duration = steadyLat
		if member.entry != nil {
			member.entry.RecordSteadyProbe(steadyLat, steadyJitter)
		}
	} else {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		duration = s1.connRTT
		if member.entry != nil {
			member.entry.RecordSuccessWithLatency(duration)
		}
	}
	if member.shared != nil {
		member.shared.releaseIfPermanent(time.Now())
	}
	return duration, nil
}

func (p *poolOutbound) setMemberProbe(member *memberState) {
	destination, host, path, useTLS, skipCertVerify, ok := p.monitor.ProbeSpec()
	if !ok {
		return
	}
	member.entry.SetProbeWithSuccess(func(ctx context.Context) (time.Duration, error) {
		return p.probeMemberWithPath(ctx, member, destination, host, path, useTLS, skipCertVerify)
	}, func(ctx context.Context) {
		used := member.entry.UsedSince(monitor.PeriodicProbeSince(ctx))
		p.scheduleExitLookup(member, used)
		if used {
			p.monitor.RefreshExitMetadata(p.ctx, member.entry)
		}
	})
}

func (p *poolOutbound) makeProbeByTagFunc(tag string) func(ctx context.Context) (time.Duration, error) {
	if p.monitor == nil {
		return nil
	}
	destination, host, path, useTLS, skipCertVerify, ok := p.monitor.ProbeSpec()
	if !ok {
		return nil
	}
	return func(ctx context.Context) (time.Duration, error) {
		p.mu.RLock()
		if len(p.members) == 0 {
			p.mu.RUnlock()
			p.mu.Lock()
			if len(p.members) == 0 {
				if err := p.initializeMembersLocked(); err != nil {
					p.mu.Unlock()
					return 0, err
				}
			}
			p.mu.Unlock()
			p.mu.RLock()
		}

		if p.membersByTag == nil && len(p.members) > 0 {
			p.mu.RUnlock()
			p.mu.Lock()
			if p.membersByTag == nil {
				p.indexMembersLocked()
			}
			p.mu.Unlock()
			p.mu.RLock()
		}

		member := p.membersByTag[tag]
		p.mu.RUnlock()

		if member == nil {
			return 0, E.New("member not found: ", tag)
		}
		return p.probeMemberWithPath(ctx, member, destination, host, path, useTLS, skipCertVerify)
	}
}

type trackedConn struct {
	net.Conn
	pool        *poolOutbound
	member      *memberState
	dialAt      time.Time
	wrote       atomic.Bool
	firstReadOK atomic.Bool
	failed      atomic.Bool
	closed      atomic.Bool
	once        sync.Once
	release     func()
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && !c.wrote.Load() {
		c.wrote.Store(true)
	}
	if err != nil && !c.closed.Load() && !c.firstReadOK.Load() && c.pool != nil && c.member != nil {
		if c.failed.CompareAndSwap(false, true) {
			c.pool.recordFailure(c.member, err)
		}
	}
	return n, err
}

func (c *trackedConn) Read(p []byte) (int, error) {
	if c.firstReadOK.Load() {
		return c.Conn.Read(p)
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.firstReadOK.CompareAndSwap(false, true) && c.member != nil && c.member.entry != nil {
			c.member.entry.RecordTrafficSuccess(time.Since(c.dialAt))
		}
		return n, err
	}
	// Detect lazy-dial proxies that accept TCP but drop immediately after first client payload.
	if err != nil && c.wrote.Load() && !c.closed.Load() && c.pool != nil && c.member != nil {
		if c.failed.CompareAndSwap(false, true) {
			c.pool.recordFailure(c.member, err)
		}
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.closed.Store(true)
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

type trackedPacketConn struct {
	net.PacketConn
	once    sync.Once
	release func()
}

func (c *trackedPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(c.release)
	return err
}

func (p *poolOutbound) incActive(member *memberState) {
	if member.shared != nil {
		member.shared.incActive()
	}
}

func (p *poolOutbound) decActive(member *memberState) {
	if member.shared != nil {
		member.shared.decActive()
	}
}

func (p *poolOutbound) getCandidateBuffer() []*memberState {
	if buf := p.candidatesPool.Get(); buf != nil {
		return buf.([]*memberState)
	}
	return make([]*memberState, 0, len(p.options.Members))
}

const maxCandidateBufferCap = 65536

func (p *poolOutbound) putCandidateBuffer(buf []*memberState) {
	if buf == nil {
		return
	}
	if cap(buf) > maxCandidateBufferCap {
		return
	}
	p.candidatesPool.Put(buf[:0])
}

// indexMembersLocked builds a stable identity index once per pool lifecycle.
// Duplicate subscription entries retain their original candidate order.
func (p *poolOutbound) indexMembersLocked() {
	p.membersByID = make(map[string][]*memberState, len(p.members))
	p.membersByTag = make(map[string]*memberState, len(p.members))
	for _, member := range p.members {
		id := p.memberIdentity(member)
		p.membersByID[id] = append(p.membersByID[id], member)
		p.membersByTag[member.tag] = member
	}
}

// Close releases the global registry reference without touching a replacement
// pool or the manager-owned named-session store.
func (p *poolOutbound) Close() error {
	if p.cancel != nil {
		p.cancel()
	}
	unregisterDialer(p.Tag(), p)
	return nil
}
