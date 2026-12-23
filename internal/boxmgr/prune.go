package boxmgr

import (
	"errors"
	"runtime/debug"
	"time"

	"easy_proxies/internal/config"
)

const (
	pruneMinTotalNodes    = 100
	pruneMinFailedNodes   = 50
	pruneMaxNodesPerExit  = 3
	pruneExitWaitMax      = 12 * time.Second
	pruneExitPollInterval = 1 * time.Second
)

// schedulePostSweepPrune trims dead subscription nodes and excessive same-exit
// duplicates out of the sing-box runtime after an initial large-pool sweep,
// retaining all healthy nodes and inline entries while reclaiming heap memory.
func (m *Manager) schedulePostSweepPrune(available, failed, total int) {
	if total < pruneMinTotalNodes || failed < pruneMinFailedNodes || failed <= available {
		return
	}
	if !m.pruneRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer m.pruneRunning.Store(false)
		m.runPostSweepPrune()
	}()
}

func (m *Manager) runPostSweepPrune() {
	m.mu.RLock()
	ctx := m.baseCtx
	cfg := m.cfg
	monitorMgr := m.monitorMgr
	minAvail := m.minAvailableNodes
	closed := m.closed
	m.mu.RUnlock()

	if closed || ctx == nil || ctx.Err() != nil || cfg == nil || monitorMgr == nil {
		return
	}
	if cfg.Mode != "pool" || len(cfg.Nodes) < pruneMinTotalNodes {
		return
	}
	hasSubscriptionNodes := false
	for _, n := range cfg.Nodes {
		if n.Source == config.NodeSourceSubscription {
			hasSubscriptionNodes = true
			break
		}
	}
	if !hasSubscriptionNodes {
		return
	}
	if minAvail < 1 {
		minAvail = 1
	}

	// Allow exit IP discovery to settle so per-exit deduplication keeps the best
	// representatives for each distinct exit before reloading.
	waitDeadline := time.Now().Add(pruneExitWaitMax)
	for time.Now().Before(waitDeadline) {
		if ctx.Err() != nil {
			return
		}
		availSnaps := monitorMgr.SnapshotFiltered(true)
		if len(availSnaps) < minAvail {
			return
		}
		withExit := 0
		for _, snap := range availSnaps {
			if snap.ExitIP != "" {
				withExit++
			}
		}
		if withExit*100 >= len(availSnaps)*85 {
			break
		}
		if waitForContext(ctx, pruneExitPollInterval) != nil {
			return
		}
	}

	availSnaps := monitorMgr.SnapshotFiltered(true)
	if len(availSnaps) < minAvail {
		return
	}

	// Build allowed key set: keep all inline nodes plus healthy subscription nodes
	// capped at pruneMaxNodesPerExit best nodes per verified exit IP.
	allowedKeys := make(map[string]struct{}, len(availSnaps))
	exitCounts := make(map[string]int, len(availSnaps))
	droppedSameExit := 0
	for _, snap := range availSnaps {
		if snap.URI == "" {
			continue
		}
		if snap.ExitIP != "" {
			if exitCounts[snap.ExitIP] >= pruneMaxNodesPerExit {
				droppedSameExit++
				continue
			}
			exitCounts[snap.ExitIP]++
		}
		key := (&config.NodeConfig{URI: snap.URI}).NodeKey()
		allowedKeys[key] = struct{}{}
	}

	prunedCount := 0
	beforeCount := 0
	err := m.ReloadWithCurrentConfig(func(current *config.Config) error {
		if current.Mode != "pool" {
			return errPruneSkipped
		}
		beforeCount = len(current.Nodes)
		if beforeCount < pruneMinTotalNodes {
			return errPruneSkipped
		}
		kept := make([]config.NodeConfig, 0, len(allowedKeys)+8)
		seen := make(map[string]struct{}, len(allowedKeys)+8)
		for _, node := range current.Nodes {
			key := node.NodeKey()
			if node.Source == config.NodeSourceInline {
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					kept = append(kept, node)
				}
				continue
			}
			if _, ok := allowedKeys[key]; !ok {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			kept = append(kept, node)
		}
		if len(kept) < minAvail || beforeCount-len(kept) < pruneMinFailedNodes {
			return errPruneSkipped
		}
		prunedCount = beforeCount - len(kept)
		current.Nodes = kept
		return nil
	}, nil)
	if err != nil {
		if err != errPruneSkipped && ctx.Err() == nil {
			m.logger.Warnf("post-sweep prune reload failed: %v", err)
		}
		return
	}
	debug.FreeOSMemory()
	m.logger.Infof("pruned %d dead/redundant nodes (%d -> %d active, dropped_same_exit=%d) and reclaimed memory",
		prunedCount, beforeCount, beforeCount-prunedCount, droppedSameExit)

	// Re-measure active nodes at low concurrency so latencies reflect true steady
	// forwarding RTT instead of initial 128-way sweep congestion.
	go monitorMgr.CalibrateAvailableNow(periodicHealthTimeout, 24)
}

var errPruneSkipped = errors.New("prune skipped")
