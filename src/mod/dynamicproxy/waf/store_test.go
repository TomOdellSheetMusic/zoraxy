package waf

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStorePersistenceAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waf.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := Event{Time: now.Add(-31 * 24 * time.Hour), ClientIP: "192.0.2.1", RuleID: 930130}
	s.Add(old)
	s.Add(Event{Time: now, ClientIP: "192.0.2.2", Route: "example.test", RuleID: 942100, RequestID: "synthetic"})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	events, err := s.Snapshot(now)
	if err != nil || len(events) != 1 || events[0].ClientIP != "192.0.2.2" || events[0].RuleID != 942100 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}

func TestStoreBatchesLowVolumeAndFlushesOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waf.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Add(Event{Time: time.Now(), ClientIP: "192.0.2.1", RuleID: 930130})
	time.Sleep(1200 * time.Millisecond)
	events, err := s.Snapshot(time.Now())
	if err != nil || len(events) != 0 {
		t.Fatalf("event flushed too early: %+v, %v", events, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	events, err = s.Snapshot(time.Now())
	if err != nil || len(events) != 1 {
		t.Fatalf("shutdown did not flush: %+v, %v", events, err)
	}
}

func TestStoreRecordsWAFMatches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "waf.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	SetStore(s)
	defer SetStore(nil)
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "http://example.test/?secret=private-query-value", strings.NewReader("q=%27+OR+1%3D1--&secret=private-body-value"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "test")
	r.Header.Set("Authorization", "Bearer private-header-value")
	if _, err := e.Inspect(r, "192.0.2.1", "example.test"); err != nil {
		t.Fatal(err)
	}
	SetStore(nil)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-query-value", "private-body-value", "private-header-value"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("database contains %q", secret)
		}
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	events, err := s.Snapshot(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.RuleID == 942100 && event.ClientIP == "192.0.2.1" && event.RequestID != "" && event.AnomalyScore != nil {
			return
		}
	}
	t.Fatalf("synthetic match missing from database: %+v", events)
}

func TestStoreCountLimit(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "waf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	events := make([]Event, retentionCount+10)
	for i := range events {
		events[i] = Event{Time: now, RuleID: 930130}
	}
	if err := s.write(events, now); err != nil {
		t.Fatal(err)
	}
	got, err := s.Snapshot(now)
	if err != nil || len(got) != retentionCount {
		t.Fatalf("count=%d err=%v", len(got), err)
	}
}
