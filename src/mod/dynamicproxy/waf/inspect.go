// Package waf contains an experimental, detection-only Coraza integration.
package waf

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	rules "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

const maxBody = 64 << 10

type portableFS struct{ fs.FS }

func (p portableFS) Open(s string) (fs.File, error) {
	return p.FS.Open(strings.ReplaceAll(s, `\`, `/`))
}

type Event struct {
	Time          time.Time `json:"time"`
	ClientIP      string    `json:"client_ip"`
	Route         string    `json:"route"`
	RuleID        int       `json:"rule_id"`
	Reason        string    `json:"reason"`
	Blocked       bool      `json:"blocked"`
	BodyInspected bool      `json:"body_inspected"`
}
type Engine struct {
	waf      coraza.WAF
	slots    chan struct{}
	blocking bool
	mu       sync.Mutex
	events   []Event
}

type Config struct {
	Blocking        bool
	ExcludedRuleIDs []int
}

func New(config ...Config) (*Engine, error) {
	var opts Config
	if len(config) > 0 {
		opts = config[0]
	}
	mode := "DetectionOnly"
	if opts.Blocking {
		mode = "On"
	}
	cfg := coraza.NewWAFConfig().WithErrorCallback(func(types.MatchedRule) {}).WithRootFS(portableFS{rules.FS}).WithDirectivesFromFile("@coraza.conf-recommended").WithDirectives("SecAuditEngine Off\nSecRuleEngine " + mode + "\nSecResponseBodyAccess Off").WithDirectivesFromFile("@crs-setup.conf.example")
	entries, err := fs.ReadDir(rules.FS, "@owasp_crs")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".conf") {
			cfg = cfg.WithDirectivesFromFile("@owasp_crs/" + e.Name())
		}
	}
	for _, id := range opts.ExcludedRuleIDs {
		if id < 900000 || id > 999999 {
			return nil, fmt.Errorf("invalid CRS rule ID %d", id)
		}
		cfg = cfg.WithDirectives(fmt.Sprintf("SecRuleRemoveById %d", id))
	}
	w, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{waf: w, slots: make(chan struct{}, 16), blocking: opts.Blocking}, nil
}

// Inspect only buffers small, declared-length form or JSON bodies; all other
// bodies remain untouched. It never uses request data in its event reason.
func (e *Engine) Inspect(r *http.Request, client, route string) (bool, error) {
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		if !e.blocking {
			e.add(Event{Time: time.Now().UTC(), ClientIP: client, Route: route, Reason: "Inspection skipped: capacity exhausted"})
			return false, nil
		}
		return false, fmt.Errorf("WAF inspection capacity exhausted")
	}
	tx := e.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(client, 0, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	for k, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(k, v)
		}
	}
	for _, v := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", v)
	}
	interruption := tx.ProcessRequestHeaders()
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	inspected := false
	if interruption == nil && r.Body != nil && r.ContentLength >= 0 && r.ContentLength <= maxBody && (strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "application/json")) {
		original := r.Body
		b, err := io.ReadAll(io.LimitReader(original, maxBody+1))
		if err != nil {
			return false, err
		}
		if int64(len(b)) != r.ContentLength {
			return false, fmt.Errorf("request body length mismatch")
		}
		r.Body = &replayBody{Reader: bytes.NewReader(b), Closer: original}
		inspected = true
		if interruption, _, err = tx.WriteRequestBody(b); err != nil {
			return false, err
		}
	}
	if interruption == nil {
		var err error
		interruption, err = tx.ProcessRequestBody()
		if err != nil {
			return false, err
		}
	}
	// Rule metadata messages are static, unlike matched data and expanded messages.
	for _, m := range tx.MatchedRules() {
		if m.Rule().ID() >= 900000 && m.Message() != "" {
			e.add(Event{Time: time.Now().UTC(), ClientIP: client, Route: route, RuleID: m.Rule().ID(), Reason: ruleReason(m.Rule().ID()), Blocked: interruption != nil, BodyInspected: inspected})
		}
	}
	tx.ProcessLogging()
	return interruption != nil, nil
}

func ruleReason(id int) string {
	switch {
	case id >= 942000 && id < 943000:
		return "SQL injection rule"
	case id >= 941000 && id < 942000:
		return "Cross-site scripting rule"
	case id >= 930000 && id < 931000:
		return "File access attack rule"
	case id >= 932000 && id < 933000:
		return "Remote command execution rule"
	case id >= 949000 && id < 950000:
		return "Inbound anomaly score threshold"
	case id >= 920000 && id < 922000:
		return "HTTP protocol rule"
	default:
		return fmt.Sprintf("CRS rule %d matched", id)
	}
}

type replayBody struct {
	io.Reader
	io.Closer
}

func (e *Engine) add(v Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.events) >= 1000 {
		copy(e.events, e.events[1:])
		e.events = e.events[:999]
	}
	e.events = append(e.events, v)
}
func (e *Engine) Events() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Event(nil), e.events...)
}
