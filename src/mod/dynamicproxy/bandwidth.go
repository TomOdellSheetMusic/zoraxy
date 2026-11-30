package dynamicproxy

import (
	"sync"
	"sync/atomic"
	"time"
)

type TargetBandwidth struct {
	Hostname string `json:"hostname"`
	Target   string `json:"target"`
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
	updated  time.Time
}

var targetBandwidth = struct {
	sync.Mutex
	targets map[bandwidthKey]*TargetBandwidth
}{targets: make(map[bandwidthKey]*TargetBandwidth)}

// A dashboard refresh renews this lease. It expires if all viewers leave.
const bandwidthTrackingLease = 15 * time.Second

var bandwidthTrackingUntil atomic.Int64

type bandwidthKey struct {
	hostname string
	target   string
}

func bandwidthHostname(endpoint *ProxyEndpoint) string {
	if endpoint.ProxyType == ProxyTypeRoot {
		return "Default route"
	}
	return endpoint.RootOrMatchingDomain
}

// countTargetPayload aggregates HTTP payload bytes by proxy rule and backend.
func countTargetPayload(hostname, target string) func(bool, int) {
	key := bandwidthKey{hostname: hostname, target: target}
	return func(upload bool, n int) {
		now := time.Now()
		if now.UnixNano() >= bandwidthTrackingUntil.Load() {
			return
		}
		targetBandwidth.Lock()
		defer targetBandwidth.Unlock()
		entry := targetBandwidth.targets[key]
		if entry == nil {
			entry = &TargetBandwidth{Hostname: hostname, Target: target}
			targetBandwidth.targets[key] = entry
		}
		if upload {
			entry.Upload += uint64(n)
		} else {
			entry.Download += uint64(n)
		}
		entry.updated = now
	}
}

// TargetBandwidthSnapshot returns recent cumulative counters. Idle entries expire
// to avoid retaining addresses from deleted or reconfigured targets indefinitely.
func TargetBandwidthSnapshot() []TargetBandwidth {
	bandwidthTrackingUntil.Store(time.Now().Add(bandwidthTrackingLease).UnixNano())
	targetBandwidth.Lock()
	defer targetBandwidth.Unlock()
	result := make([]TargetBandwidth, 0, len(targetBandwidth.targets))
	for key, entry := range targetBandwidth.targets {
		if time.Since(entry.updated) > 5*time.Minute {
			delete(targetBandwidth.targets, key)
			continue
		}
		result = append(result, *entry)
	}
	return result
}
