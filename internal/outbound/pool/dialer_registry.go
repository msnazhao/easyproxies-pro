package pool

import (
	"context"
	"net"
	"strings"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
)

type NetDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

var dialerRegistry sync.Map // map[string]*poolDialerAdapter

type poolDialerAdapter struct {
	pool *poolOutbound
}

func (a *poolDialerAdapter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dest := M.ParseSocksaddr(address)
	return a.pool.DialContext(ctx, network, dest)
}

type regionDialerAdapter struct {
	pool   *poolOutbound
	region string
}

func (a *regionDialerAdapter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dest := M.ParseSocksaddr(address)
	return a.pool.DialRegionContext(ctx, a.region, network, dest)
}

func registerDialer(tag string, p *poolOutbound) {
	dialerRegistry.Store(tag, &poolDialerAdapter{pool: p})
}

func GetDialer(tag string) (NetDialer, bool) {
	v, ok := dialerRegistry.Load(tag)
	if !ok {
		return nil, false
	}
	return v.(NetDialer), true
}

// GetRegionDialer returns a lightweight region/country-scoped view over an
// existing pool without allocating duplicate poolOutbound instances.
func GetRegionDialer(poolTag, regionOrCountry string) (NetDialer, bool) {
	v, ok := dialerRegistry.Load(poolTag)
	if !ok {
		return nil, false
	}
	adapter, ok := v.(*poolDialerAdapter)
	if !ok || adapter.pool == nil {
		return nil, false
	}
	region := strings.ToLower(strings.TrimSpace(regionOrCountry))
	if region == "" {
		return adapter, true
	}
	return &regionDialerAdapter{pool: adapter.pool, region: region}, true
}

func ResetDialerRegistry() {
	dialerRegistry.Range(func(key, _ any) bool {
		dialerRegistry.Delete(key)
		return true
	})
}

func unregisterDialer(tag string, p *poolOutbound) {
	value, ok := dialerRegistry.Load(tag)
	if !ok {
		return
	}
	adapter, ok := value.(*poolDialerAdapter)
	if ok && adapter.pool == p {
		dialerRegistry.CompareAndDelete(tag, value)
	}
}
