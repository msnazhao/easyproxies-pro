package monitor

import (
	"testing"
	"time"

	"easy_proxies/internal/ipmeta"
)

func TestSnapshotRankingPrioritizesUniqueExitBestAndDemotesDuplicates(t *testing.T) {
	mgr, err := NewManager(Config{ProbeTarget: "https://cp.cloudflare.com/gen_204"})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()

	_, host, path, useTLS, _, ok := mgr.ProbeSpec()
	if !ok || !useTLS || host != "cp.cloudflare.com" || path != "/gen_204" {
		t.Fatalf("ProbeSpec = host=%q path=%q tls=%v ok=%v", host, path, useTLS, ok)
	}

	exit1Fast := mgr.Register(NodeInfo{Tag: "exit1-fast", URI: "ss://a@1.1.1.1:443"})
	exit1Slow := mgr.Register(NodeInfo{Tag: "exit1-slow", URI: "ss://b@1.1.1.2:443"})
	exit2Mid := mgr.Register(NodeInfo{Tag: "exit2-mid", URI: "ss://c@2.2.2.2:443"})

	for _, h := range []*EntryHandle{exit1Fast, exit1Slow, exit2Mid} {
		h.MarkInitialCheckDone(true)
	}
	exit1Fast.RecordProbeStability(40*time.Millisecond, 45*time.Millisecond)
	exit1Slow.RecordProbeStability(90*time.Millisecond, 95*time.Millisecond)
	exit2Mid.RecordProbeStability(120*time.Millisecond, 125*time.Millisecond)

	exit1Fast.SetExit(ipmeta.Location{IP: "8.8.8.8", ISO: "US"})
	exit1Slow.SetExit(ipmeta.Location{IP: "8.8.8.8", ISO: "US"})
	exit2Mid.SetExit(ipmeta.Location{IP: "1.1.1.1", ISO: "DE"})

	snaps := mgr.SnapshotFiltered(true)
	if len(snaps) != 3 {
		t.Fatalf("got %d snapshots, want 3", len(snaps))
	}
	// Unique-exit primaries (exit1-fast, exit2-mid) must precede duplicate-exit backup (exit1-slow).
	if snaps[0].Tag != "exit1-fast" || snaps[0].ExitRank != 1 {
		t.Fatalf("snaps[0] = %s (rank %d), want exit1-fast (rank 1)", snaps[0].Tag, snaps[0].ExitRank)
	}
	if snaps[1].Tag != "exit2-mid" || snaps[1].ExitRank != 1 {
		t.Fatalf("snaps[1] = %s (rank %d), want exit2-mid (rank 1)", snaps[1].Tag, snaps[1].ExitRank)
	}
	if snaps[2].Tag != "exit1-slow" || snaps[2].ExitRank != 2 {
		t.Fatalf("snaps[2] = %s (rank %d), want exit1-slow (rank 2)", snaps[2].Tag, snaps[2].ExitRank)
	}
}

func TestSteadyLatencySuppressesColdStartAndSingleSpikes(t *testing.T) {
	mgr, err := NewManager(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()

	node := mgr.Register(NodeInfo{Tag: "steady", URI: "ss://a@1.1.1.1:443"})
	node.MarkInitialCheckDone(true)

	// Cold DNS first connection (650ms) followed by warmed second connection (50ms).
	node.RecordProbeStability(650*time.Millisecond, 50*time.Millisecond)
	if got := node.LastLatency(); got > 70*time.Millisecond {
		t.Fatalf("cold-start overhead leaked into steady latency: got %v, want <=70ms", got)
	}

	// Steady readings establish baseline, then a single 950ms network spike arrives.
	node.RecordSteadyProbe(52*time.Millisecond, 3*time.Millisecond)
	node.RecordSteadyProbe(54*time.Millisecond, 4*time.Millisecond)
	beforeSpike := node.LastLatency()
	node.RecordSteadyProbe(950*time.Millisecond, 20*time.Millisecond)
	afterSpike := node.LastLatency()
	if afterSpike > beforeSpike+30*time.Millisecond {
		t.Fatalf("single spike caused excessive latency jump: before=%v after=%v", beforeSpike, afterSpike)
	}

	// Slow third-party traffic target must not corrupt the unified probe latency baseline.
	node.RecordTrafficSuccess(1800 * time.Millisecond)
	if got := node.LastLatency(); got != afterSpike {
		t.Fatalf("live traffic RTT corrupted probe latency baseline: before=%v after=%v", afterSpike, got)
	}

	// Clear congestion relief (e.g. 280ms initial sweep -> 25ms quiet probe) must
	// converge immediately instead of staying stuck near 200ms.
	congested := mgr.Register(NodeInfo{Tag: "congested", URI: "ss://b@2.2.2.2:443"})
	congested.MarkInitialCheckDone(true)
	congested.RecordSteadyProbe(280*time.Millisecond, 20*time.Millisecond)
	congested.RecordSteadyProbe(25*time.Millisecond, 2*time.Millisecond)
	if got := congested.LastLatency(); got > 40*time.Millisecond {
		t.Fatalf("congestion relief did not converge downward quickly: got %v, want <=40ms", got)
	}
}
