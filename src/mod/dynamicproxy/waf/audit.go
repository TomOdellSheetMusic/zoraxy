package waf

import (
	"encoding/json"
	"log"
	"os"
	"sync/atomic"
	"time"
)

// auditEvents is opt-in. Logging is asynchronous and bounded so a slow
// syslog/journal cannot hold up proxy requests. Events contain no URL, headers,
// body or CRS match data; the existing Event fields are the explicit allowlist.
var auditEvents chan Event
var auditDropped atomic.Uint64

func init() {
	if os.Getenv("ZORAXY_WAF_SYSLOG") != "1" {
		return
	}
	auditEvents = make(chan Event, 1024)
	go auditWorker(auditEvents)
}

func emitAuditEvent(event Event) {
	if auditEvents == nil || event.Mode == "detection" {
		return
	}
	select {
	case auditEvents <- event:
	default:
		auditDropped.Add(1)
	}
}

func auditWorker(events <-chan Event) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case event, ok := <-events:
			if !ok {
				return
			}
			data, err := json.Marshal(struct {
				Event
				WAFAction string `json:"waf_action"`
			}{event, event.Action})
			if err != nil {
				auditDropped.Add(1)
				continue
			}
			log.Printf("ZORAXY_WAF %s", data)
		case <-ticker.C:
			if n := auditDropped.Swap(0); n > 0 {
				log.Printf("ZORAXY_WAF_DROPPED %d", n)
			}
		}
	}
}
