package pool

import (
	"math/rand/v2"
	"sort"
	"strings"
	"time"

	"easy_proxies/internal/geoip"
	"easy_proxies/internal/monitor"
)

const (
	optimalTierMinCount      = 4
	optimalTierMaxCount      = 24
	optimalTierFraction      = 30
	optimalScoreHardCapMs    = 1500
	optimalScoreSpreadMs     = 250
	minStableSuccessPermille = 800
)

type scoredMember struct {
	member  *memberState
	score   int64
	latency time.Duration
	rate    int32
}

func memberScore(m *memberState) (score int64, latency time.Duration, rate int32) {
	if m == nil || m.entry == nil {
		return 0, 0, 1000
	}
	latency = m.entry.LastLatency()
	score = m.entry.QualityScore()
	if score <= 0 && latency > 0 {
		score = max(int64(1), latency.Milliseconds())
	}
	rate = m.entry.SuccessRatePermille()
	return score, latency, rate
}

func betterMember(a, b scoredMember) bool {
	if a.score > 0 && b.score > 0 {
		if a.score != b.score {
			return a.score < b.score
		}
	} else if a.score > 0 {
		return true
	} else if b.score > 0 {
		return false
	}
	if a.latency > 0 && b.latency > 0 && a.latency != b.latency {
		return a.latency < b.latency
	}
	return a.member.tag < b.member.tag
}

// dedupeByExitBest collapses nodes sharing the same measured exit IP down to the
// single highest-quality node per exit, keeping remaining duplicates as backups.
func dedupeByExitBest(candidates []*memberState) (primaries []*memberState, backups []*memberState) {
	if len(candidates) <= 1 {
		return candidates, nil
	}
	bestIdxByExit := make(map[string]int, len(candidates))
	primaries = make([]*memberState, 0, len(candidates))
	var bestScored []scoredMember

	for _, m := range candidates {
		exitIP := ""
		if m.entry != nil {
			exitIP = m.entry.ExitIP()
		}
		if exitIP == "" {
			primaries = append(primaries, m)
			bestScored = append(bestScored, scoredMember{member: m})
			continue
		}
		s, l, r := memberScore(m)
		cur := scoredMember{member: m, score: s, latency: l, rate: r}
		idx, exists := bestIdxByExit[exitIP]
		if !exists {
			bestIdxByExit[exitIP] = len(primaries)
			primaries = append(primaries, m)
			bestScored = append(bestScored, cur)
			continue
		}
		if betterMember(cur, bestScored[idx]) {
			backups = append(backups, primaries[idx])
			primaries[idx] = m
			bestScored[idx] = cur
		} else {
			backups = append(backups, m)
		}
	}
	return primaries, backups
}

// selectOptimalTier narrows unique-exit candidates to the top-performing stable
// subset so random/balanced selection only picks fast, reliable connections.
func selectOptimalTier(candidates []*memberState) []scoredMember {
	primaries, _ := dedupeByExitBest(candidates)
	if len(primaries) == 0 {
		return nil
	}
	ranked := make([]scoredMember, 0, len(primaries))
	measuredCount := 0
	for _, m := range primaries {
		s, l, r := memberScore(m)
		if s > 0 {
			measuredCount++
		}
		ranked = append(ranked, scoredMember{member: m, score: s, latency: l, rate: r})
	}
	if measuredCount == 0 {
		return ranked
	}

	measured := make([]scoredMember, 0, measuredCount)
	for _, item := range ranked {
		if item.score > 0 {
			measured = append(measured, item)
		}
	}
	sort.Slice(measured, func(i, j int) bool {
		return betterMember(measured[i], measured[j])
	})

	// Prefer nodes with verified stability; fall back to all measured if none qualify.
	stable := make([]scoredMember, 0, len(measured))
	for _, item := range measured {
		if item.rate >= minStableSuccessPermille {
			stable = append(stable, item)
		}
	}
	if len(stable) > 0 {
		measured = stable
	}

	if len(measured) <= optimalTierMinCount {
		return measured
	}

	bestScore := measured[0].score
	scoreCap := max(bestScore*2, bestScore+optimalScoreSpreadMs)
	if bestScore < optimalScoreHardCapMs && scoreCap > optimalScoreHardCapMs {
		scoreCap = optimalScoreHardCapMs
	}

	maxCount := len(measured) * optimalTierFraction / 100
	if maxCount < optimalTierMinCount {
		maxCount = optimalTierMinCount
	}
	if maxCount > optimalTierMaxCount {
		maxCount = optimalTierMaxCount
	}
	if maxCount > len(measured) {
		maxCount = len(measured)
	}

	tier := make([]scoredMember, 0, maxCount)
	for _, item := range measured {
		if len(tier) >= maxCount {
			break
		}
		if len(tier) >= optimalTierMinCount && item.score > scoreCap {
			break
		}
		tier = append(tier, item)
	}
	if len(tier) == 0 {
		return measured[:min(len(measured), optimalTierMinCount)]
	}
	return tier
}

// selectOptimalRandom picks randomly among the optimal tier with inverse-score
// weighting so faster, lower-jitter exits receive more traffic while preserving
// exit diversity across concurrent requests.
func (p *poolOutbound) selectOptimalRandom(candidates []*memberState) *memberState {
	tier := selectOptimalTier(candidates)
	if len(tier) == 0 {
		return candidates[0]
	}
	if len(tier) == 1 {
		return tier[0].member
	}
	if tier[0].score <= 0 {
		return tier[rand.IntN(len(tier))].member
	}

	// Weight inversely to score (scaled integer arithmetic, zero float precision issues).
	var totalWeight int64
	weights := make([]int64, len(tier))
	maxScore := tier[len(tier)-1].score
	base := maxScore + 100
	for i, item := range tier {
		w := (base * 100) / max(int64(1), item.score)
		if w < 1 {
			w = 1
		}
		weights[i] = w
		totalWeight += w
	}
	pick := rand.Int64N(totalWeight)
	var acc int64
	for i, w := range weights {
		acc += w
		if pick < acc {
			return tier[i].member
		}
	}
	return tier[0].member
}

func (p *poolOutbound) selectBestQuality(candidates []*memberState) *memberState {
	primaries, _ := dedupeByExitBest(candidates)
	var selected scoredMember
	hasSelected := false
	for _, m := range primaries {
		s, l, r := memberScore(m)
		if s <= 0 && l <= 0 {
			continue
		}
		cur := scoredMember{member: m, score: s, latency: l, rate: r}
		if !hasSelected || betterMember(cur, selected) {
			selected = cur
			hasSelected = true
		}
	}
	if hasSelected {
		return selected.member
	}
	idx := int(p.rrCounter.Add(1)-1) % len(primaries)
	return primaries[idx]
}

// matchesRegionOrCountry supports both named GeoIP regions ("jp", "us", ..., "other")
// and any ISO alpha-2 country code ("nl", "ca", "it", ...).
func matchesRegionOrCountry(entry *monitor.EntryHandle, selector string) bool {
	if selector == "" {
		return true
	}
	if entry == nil || !entry.ExitKnown() {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(selector))
	if lower == geoip.RegionOther {
		return entry.ExitRegion() == geoip.RegionOther
	}
	if len(lower) == 2 {
		if strings.EqualFold(entry.ExitCountryCode(), lower) {
			return true
		}
	}
	return entry.ExitRegion() == lower
}
