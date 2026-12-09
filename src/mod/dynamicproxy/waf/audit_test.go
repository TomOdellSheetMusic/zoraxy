package waf

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"testing"
	"time"
)

func TestAuditWorkerWritesMinimalJSON(t *testing.T) {
	var output bytes.Buffer
	old := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(old)
	events := make(chan Event, 1)
	events <- Event{Time: time.Unix(100, 0).UTC(), ClientIP: "192.0.2.1", Route: "example.test", RuleID: 942100, Action: "detected"}
	close(events)
	auditWorker(events)
	line := output.String()
	index := strings.Index(line, "ZORAXY_WAF ")
	if index < 0 {
		t.Fatal("missing WAF marker")
	}
	var event map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line[index+len("ZORAXY_WAF "):])), &event); err != nil {
		t.Fatal(err)
	}
	if event["client_ip"] != "192.0.2.1" || event["rule_id"] != float64(942100) {
		t.Fatalf("unexpected event: %v", event)
	}
	for _, key := range []string{"body", "headers", "uri", "query"} {
		if _, ok := event[key]; ok {
			t.Fatalf("sensitive field %s included", key)
		}
	}
}

func TestAuditQueueDoesNotBlock(t *testing.T) {
	old := auditEvents
	defer func() { auditEvents = old }()
	auditEvents = make(chan Event, 1)
	emitAuditEvent(Event{})
	before := auditDropped.Load()
	emitAuditEvent(Event{})
	if auditDropped.Load() != before+1 {
		t.Fatal("queue overflow not counted")
	}
}

func TestDetectionModeDoesNotEmitAudit(t *testing.T) {
	old := auditEvents
	defer func() { auditEvents = old }()
	auditEvents = make(chan Event, 2)
	emitAuditEvent(Event{Mode: "detection", Action: "detected"})
	if len(auditEvents) != 0 {
		t.Fatal("detection-only event sent to external audit feed")
	}
	emitAuditEvent(Event{Mode: "blocking", Action: "blocked", Blocked: true})
	if len(auditEvents) != 1 {
		t.Fatal("blocking event missing from audit feed")
	}
}
