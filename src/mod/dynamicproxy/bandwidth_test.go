package dynamicproxy

import (
	"testing"
	"time"
)

func TestTargetBandwidthSeparatesRulesSharingBackend(t *testing.T) {
	targetBandwidth.Lock()
	targetBandwidth.targets = make(map[bandwidthKey]*TargetBandwidth)
	targetBandwidth.Unlock()
	TargetBandwidthSnapshot() // Activate tracking as a dashboard request would.
	countTargetPayload("one.example", "backend:80")(true, 100)
	countTargetPayload("two.example", "backend:80")(false, 250)
	snapshot := TargetBandwidthSnapshot()
	if len(snapshot) != 2 {
		t.Fatalf("got %d targets, want 2", len(snapshot))
	}
	byHost := make(map[string]TargetBandwidth)
	for _, entry := range snapshot {
		byHost[entry.Hostname] = entry
	}
	if byHost["one.example"].Upload != 100 || byHost["one.example"].Download != 0 || byHost["two.example"].Upload != 0 || byHost["two.example"].Download != 250 {
		t.Fatalf("unexpected counters: %+v", byHost)
	}
}

func TestBandwidthTrackingExpiresAndResumes(t *testing.T) {
	targetBandwidth.Lock()
	targetBandwidth.targets = make(map[bandwidthKey]*TargetBandwidth)
	targetBandwidth.Unlock()
	bandwidthTrackingUntil.Store(0)
	count := countTargetPayload("example.com", "backend:80")
	count(true, 1)
	TargetBandwidthSnapshot()
	count(true, 2)
	bandwidthTrackingUntil.Store(time.Now().Add(-time.Second).UnixNano())
	count(true, 4)
	snapshot := TargetBandwidthSnapshot()
	if len(snapshot) != 1 || snapshot[0].Upload != 2 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	count(false, 8)
	snapshot = TargetBandwidthSnapshot()
	if snapshot[0].Download != 8 {
		t.Fatalf("tracking did not resume: %+v", snapshot)
	}
}
