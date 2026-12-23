package monitor

import (
	"math/bits"
	"sort"
	"time"
)

const (
	qualityWindowBits  = 16
	qualityWarmupBonus = 120
	qualityFailWeight  = 2000.0
)

func (e *entry) recordWindowOutcomeLocked(ok bool) {
	e.recentBits <<= 1
	if ok {
		e.recentBits |= 1
		if e.consecutiveOK < 65535 {
			e.consecutiveOK++
		}
	} else {
		e.consecutiveOK = 0
	}
	if e.recentTotal < qualityWindowBits {
		e.recentTotal++
	}
}

func (e *entry) recentSuccessRateLocked() (float64, int) {
	if e.recentTotal == 0 {
		return 1.0, 0
	}
	mask := uint16((uint32(1) << e.recentTotal) - 1)
	okCount := bits.OnesCount16(e.recentBits & mask)
	return float64(okCount) / float64(e.recentTotal), int(e.recentTotal)
}

func median3(a, b, c time.Duration) time.Duration {
	if a > b {
		a, b = b, a
	}
	if b > c {
		b = c
	}
	if a > b {
		return a
	}
	return b
}

func (e *entry) pushProbeSampleLocked(sample time.Duration) time.Duration {
	if sample > 60*time.Second {
		sample = 60 * time.Second
	}
	e.probeSamples[e.probeSampleIdx] = sample
	e.probeSampleIdx = (e.probeSampleIdx + 1) % 3
	if e.probeSampleCount < 3 {
		e.probeSampleCount++
	}
	if e.probeSampleCount == 1 {
		return sample
	}
	if e.probeSampleCount == 2 {
		// Suppress one-off upward spikes while allowing genuine latency improvements.
		a, b := e.probeSamples[0], e.probeSamples[1]
		if b > a*2 {
			return a * 3 / 2
		}
		return (a + b) / 2
	}
	return median3(e.probeSamples[0], e.probeSamples[1], e.probeSamples[2])
}

// updateLatencyLocked applies asymmetric steady-state filtering:
//   - Downward drops converge quickly because lower RTT cannot be forged and
//     usually means an earlier measurement suffered from batch-sweep congestion.
//   - Upward jumps pass through median-of-3 + 1.5x winsorized EWMA to block spikes.
func (e *entry) updateLatencyLocked(sample time.Duration) {
	if sample <= 0 {
		return
	}
	if e.ewmaLatency > 0 && sample < e.ewmaLatency*3/4 {
		// Reset spike window on clear congestion relief so displayed latency tracks reality.
		e.probeSamples[0] = sample
		e.probeSampleCount = 1
		e.probeSampleIdx = 1
		e.ewmaLatency = (e.ewmaLatency + sample*3) / 4
		if sample < e.ewmaLatency && e.ewmaLatency-sample > 10*time.Millisecond {
			e.ewmaLatency = sample
		}
		return
	}
	filtered := e.pushProbeSampleLocked(sample)
	if e.ewmaLatency <= 0 {
		e.ewmaLatency = filtered
		return
	}
	if filtered < e.ewmaLatency {
		diff := e.ewmaLatency - filtered
		if e.jitter <= 0 {
			e.jitter = diff
		} else {
			e.jitter = (e.jitter*3 + diff) / 4
		}
		e.ewmaLatency = (e.ewmaLatency + filtered*3) / 4
		return
	}
	clamped := filtered
	if maxUp := e.ewmaLatency * 3 / 2; clamped > maxUp {
		clamped = maxUp
	}
	diff := clamped - e.ewmaLatency
	if e.jitter <= 0 {
		e.jitter = diff
	} else {
		e.jitter = (e.jitter*3 + diff) / 4
	}
	e.ewmaLatency = (e.ewmaLatency*3 + clamped) / 4
}

func (e *entry) updateSteadyJitterLocked(steadyJitter time.Duration) {
	if steadyJitter < 0 {
		return
	}
	if e.jitter <= 0 {
		e.jitter = steadyJitter
		return
	}
	e.jitter = (e.jitter*3 + steadyJitter) / 4
}

func (e *entry) computeQualityScoreLocked() int64 {
	lat := e.ewmaLatency
	if lat <= 0 {
		lat = e.lastProbe
	}
	if lat <= 0 {
		return 0
	}
	latMs := lat.Milliseconds()
	if latMs <= 0 {
		latMs = 1
	}
	jitterMs := e.jitter.Milliseconds()
	rate, samples := e.recentSuccessRateLocked()
	failPenalty := int64(0)
	if samples > 0 && rate < 1.0 {
		failPenalty = int64((1.0 - rate) * qualityFailWeight)
	}
	warmupPenalty := int64(0)
	if e.consecutiveOK < 2 {
		warmupPenalty = qualityWarmupBonus
	}
	score := latMs + jitterMs/4 + failPenalty + warmupPenalty
	if score <= 0 {
		score = 1
	}
	return score
}

func (e *entry) syncQualityFastLocked() {
	score := e.computeQualityScoreLocked()
	e.qualityScoreMs.Store(score)
	rate, samples := e.recentSuccessRateLocked()
	if samples == 0 {
		e.successRatePermille.Store(1000)
	} else {
		e.successRatePermille.Store(int32(rate * 1000))
	}
}

// RecordSteadyProbe records a post-warmup steady-state probe latency and
// measured steady jitter (excluding first-connect DNS/cold-start overhead).
func (h *EntryHandle) RecordSteadyProbe(steadyLatency, steadyJitter time.Duration) {
	if h == nil || h.ref == nil {
		return
	}
	e := h.ref
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.success++
	e.lastOK = now
	e.lastError = ""
	e.recordWindowOutcomeLocked(true)
	e.recordWindowOutcomeLocked(true)
	e.updateLatencyLocked(steadyLatency)
	if steadyJitter > 0 {
		e.updateSteadyJitterLocked(steadyJitter)
	}
	if e.ewmaLatency > 0 {
		e.lastProbe = e.ewmaLatency
	} else {
		e.lastProbe = steadyLatency
	}
	e.lastProbeAt = now
	e.syncQualityFastLocked()
	latMs := e.lastProbe.Milliseconds()
	if latMs == 0 && e.lastProbe > 0 {
		latMs = 1
	}
	e.appendTimelineLocked(true, latMs, "")
}

// RecordProbeStability filters cold-start DNS overhead from a two-connection
// probe pair before updating steady-state latency and jitter.
func (h *EntryHandle) RecordProbeStability(warmupRTT, steadyRTT time.Duration) {
	if steadyRTT <= 0 {
		h.RecordSteadyProbe(warmupRTT, 0)
		return
	}
	// If the first connection was significantly slower than the warmed second
	// connection, treat the difference as cold DNS/handshake setup rather than
	// link jitter.
	if warmupRTT > steadyRTT*13/10 {
		h.RecordSteadyProbe(steadyRTT, 0)
		return
	}
	diff := warmupRTT - steadyRTT
	if diff < 0 {
		diff = -diff
	}
	effective := (steadyRTT*2 + warmupRTT) / 3
	h.RecordSteadyProbe(effective, diff)
}

// RecordTrafficSuccess updates recent reliability from live traffic without
// mixing variable third-party target distances into the unified probe baseline.
func (h *EntryHandle) RecordTrafficSuccess(firstByteRTT time.Duration) {
	if h == nil || h.ref == nil {
		return
	}
	e := h.ref
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastOK = time.Now()
	e.recordWindowOutcomeLocked(true)
	if e.ewmaLatency <= 0 && e.lastProbe <= 0 && firstByteRTT > 0 && firstByteRTT < 15*time.Second {
		e.updateLatencyLocked(firstByteRTT)
	}
	e.syncQualityFastLocked()
}

func (h *EntryHandle) QualityScore() int64 {
	if h == nil || h.ref == nil {
		return 0
	}
	return h.ref.qualityScoreMs.Load()
}

func (h *EntryHandle) SuccessRatePermille() int32 {
	if h == nil || h.ref == nil {
		return 1000
	}
	return h.ref.successRatePermille.Load()
}

func snapshotHealthy(s Snapshot) bool {
	return s.InitialCheckDone && s.Available && !s.Blacklisted
}

func snapshotMetric(s Snapshot) int64 {
	if s.QualityScore > 0 {
		return s.QualityScore
	}
	return s.LastLatencyMs
}

func compareSnapshotQuality(a, b Snapshot) bool {
	ma, mb := snapshotMetric(a), snapshotMetric(b)
	if ma < 0 && mb < 0 {
		if a.Name == b.Name {
			return a.Tag < b.Tag
		}
		return a.Name < b.Name
	}
	if ma < 0 {
		return false
	}
	if mb < 0 {
		return true
	}
	if ma != mb {
		return ma < mb
	}
	if a.LastLatencyMs != b.LastLatencyMs {
		if a.LastLatencyMs < 0 {
			return false
		}
		if b.LastLatencyMs < 0 {
			return true
		}
		return a.LastLatencyMs < b.LastLatencyMs
	}
	if a.Name == b.Name {
		return a.Tag < b.Tag
	}
	return a.Name < b.Name
}

func rankAndSortSnapshots(snapshots []Snapshot) {
	if len(snapshots) == 0 {
		return
	}
	byExit := make(map[string][]int)
	for i := range snapshots {
		if snapshotHealthy(snapshots[i]) && snapshots[i].ExitIP != "" {
			byExit[snapshots[i].ExitIP] = append(byExit[snapshots[i].ExitIP], i)
		}
	}
	for _, idxs := range byExit {
		if len(idxs) == 1 {
			snapshots[idxs[0]].ExitRank = 1
			continue
		}
		sort.Slice(idxs, func(a, b int) bool {
			return compareSnapshotQuality(snapshots[idxs[a]], snapshots[idxs[b]])
		})
		for rank, idx := range idxs {
			snapshots[idx].ExitRank = rank + 1
		}
	}

	sort.Slice(snapshots, func(i, j int) bool {
		hi, hj := snapshotHealthy(snapshots[i]), snapshotHealthy(snapshots[j])
		if hi != hj {
			return hi
		}
		if hi && hj {
			dupI := snapshots[i].ExitRank > 1
			dupJ := snapshots[j].ExitRank > 1
			if dupI != dupJ {
				return !dupI
			}
			if dupI && dupJ && snapshots[i].ExitRank != snapshots[j].ExitRank {
				return snapshots[i].ExitRank < snapshots[j].ExitRank
			}
		}
		return compareSnapshotQuality(snapshots[i], snapshots[j])
	})
}
