// Package waf contains an experimental, detection-only Coraza integration.
package waf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	plugins "github.com/corazawaf/coraza-coreruleset/plugins"
	rules "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/google/uuid"
)

const maxBody = 256 << 10

type combinedFS struct{}

func (combinedFS) Open(name string) (fs.File, error) {
	name = strings.ReplaceAll(name, `\`, `/`)
	if strings.HasPrefix(name, "@owasp_plugins/") {
		return plugins.FS.Open(name)
	}
	return rules.FS.Open(name)
}

// Presets are official OWASP CRS plugins; an empty preset enables none.
var presets = map[string]bool{"nextcloud": true, "wordpress": true, "drupal": true, "dokuwiki": true, "phpbb": true, "phpmyadmin": true, "cpanel": true, "xenforo": true}

func ValidPreset(name string) bool { return name == "" || presets[name] }

type Event struct {
	RequestID      string    `json:"request_id"`
	Time           time.Time `json:"time"`
	ClientIP       string    `json:"client_ip"`
	Route          string    `json:"route"`
	RuleID         int       `json:"rule_id"`
	Reason         string    `json:"reason"`
	Blocked        bool      `json:"blocked"`
	BodyInspected  bool      `json:"body_inspected"`
	Action         string    `json:"action"`
	Mode           string    `json:"mode,omitempty"`
	AnomalyScore   *int      `json:"anomaly_score,omitempty"`
	ScoreThreshold *int      `json:"score_threshold,omitempty"`
}
type Engine struct {
	waf               coraza.WAF
	slots             chan struct{}
	blocking          bool
	mu                sync.Mutex
	events            []Event
	requests          atomic.Uint64
	bodyInspected     atomic.Uint64
	bodySkipped       atomic.Uint64
	inspectionSkipped atomic.Uint64
	inspectionErrors  atomic.Uint64
}

type Stats struct {
	Requests          uint64 `json:"requests"`
	BodyInspected     uint64 `json:"body_inspected"`
	BodySkipped       uint64 `json:"body_skipped"`
	InspectionSkipped uint64 `json:"inspection_skipped"`
	InspectionErrors  uint64 `json:"inspection_errors"`
}

func (e *Engine) Stats() Stats {
	return Stats{e.requests.Load(), e.bodyInspected.Load(), e.bodySkipped.Load(), e.inspectionSkipped.Load(), e.inspectionErrors.Load()}
}

func (e *Engine) Mode() string {
	if e.blocking {
		return "blocking"
	}
	return "detection"
}

type Config struct {
	Blocking        bool
	ExcludedRuleIDs []int
	ExclusionPreset string
	PathExclusions  []PathExclusion
}

type PathExclusion struct {
	RuleID int    `json:"rule_id"`
	Path   string `json:"path"`
}

func validExactPath(path string) bool {
	if len(path) == 0 || len(path) > 512 || path[0] != '/' || strings.Contains(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	for _, c := range path {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("/-._~", c)) {
			return false
		}
	}
	return true
}
func ValidatePathExclusions(exclusions []PathExclusion) error {
	if len(exclusions) > 100 {
		return fmt.Errorf("too many path exclusions")
	}
	for _, ex := range exclusions {
		if ex.RuleID < 900000 || ex.RuleID > 999999 || ex.RuleID == 949110 || ex.RuleID == 949111 || !validExactPath(ex.Path) {
			return fmt.Errorf("invalid path exclusion")
		}
	}
	return nil
}

func New(config ...Config) (*Engine, error) {
	var opts Config
	if len(config) > 0 {
		opts = config[0]
	}
	if !ValidPreset(opts.ExclusionPreset) {
		return nil, fmt.Errorf("unknown CRS exclusion preset %q", opts.ExclusionPreset)
	}
	mode := "DetectionOnly"
	if opts.Blocking {
		mode = "On"
	}
	cfg := coraza.NewWAFConfig().WithErrorCallback(func(types.MatchedRule) {}).WithRootFS(combinedFS{}).WithDirectivesFromFile("@coraza.conf-recommended").WithDirectives("SecAuditEngine Off\nSecRuleEngine " + mode + "\nSecResponseBodyAccess Off").WithDirectivesFromFile("@crs-setup.conf.example")
	if err := ValidatePathExclusions(opts.PathExclusions); err != nil {
		return nil, err
	}
	for i, ex := range opts.PathExclusions {
		cfg = cfg.WithDirectives(fmt.Sprintf(`SecRule REQUEST_FILENAME "@streq %s" "id:%d,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=%d"`, ex.Path, 10000000+i, ex.RuleID))
	}
	pluginPath := func(stage string) string {
		return "@owasp_plugins/" + opts.ExclusionPreset + "-rule-exclusions-" + stage + ".conf"
	}
	if opts.ExclusionPreset != "" {
		for _, stage := range []string{"config", "before"} {
			name := pluginPath(stage)
			if _, err := fs.Stat(plugins.FS, name); err != nil {
				return nil, fmt.Errorf("missing exclusion plugin %s: %w", name, err)
			}
			cfg = cfg.WithDirectivesFromFile(name)
		}
	}
	entries, err := fs.ReadDir(rules.FS, "@owasp_crs")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".conf") {
			cfg = cfg.WithDirectivesFromFile("@owasp_crs/" + e.Name())
		}
	}
	if opts.ExclusionPreset != "" {
		name := pluginPath("after")
		if _, err := fs.Stat(plugins.FS, name); err == nil {
			cfg = cfg.WithDirectivesFromFile(name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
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
	// Log is absent from the public MatchedRule interface in Coraza v3. Fail
	// initialization if the pinned implementation no longer exposes it.
	probe := w.NewTransaction()
	probe.ProcessConnection("127.0.0.1", 0, "", 0)
	probe.ProcessURI("/", "GET", "HTTP/1.1")
	probe.AddRequestHeader("Host", "example.test")
	probe.ProcessRequestHeaders()
	matches := probe.MatchedRules()
	if len(matches) == 0 {
		probe.Close()
		return nil, fmt.Errorf("cannot verify Coraza match logging support")
	}
	for _, match := range matches {
		if _, ok := match.(interface{ Log() bool }); !ok {
			probe.Close()
			return nil, fmt.Errorf("Coraza match logging support unavailable")
		}
	}
	probe.Close()
	return &Engine{waf: w, slots: make(chan struct{}, 16), blocking: opts.Blocking}, nil
}

// Inspect only buffers small, declared-length form or JSON bodies; all other
// bodies remain untouched. It never uses request data in its event reason.
func (e *Engine) Inspect(r *http.Request, client, route string) (bool, error) {
	requestID := uuid.NewString()
	e.requests.Add(1)
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		e.inspectionSkipped.Add(1)
		if !e.blocking {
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
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 && !(r.ContentLength >= 0 && r.ContentLength <= maxBody && (strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "application/json"))) {
		e.bodySkipped.Add(1)
	}
	if interruption == nil && r.Body != nil && r.ContentLength >= 0 && r.ContentLength <= maxBody && (strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "application/json")) {
		original := r.Body
		b, err := io.ReadAll(io.LimitReader(original, maxBody+1))
		if err != nil {
			e.inspectionErrors.Add(1)
			if !e.blocking {
				r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(b), original), Closer: original}
				return false, nil
			}
			return false, err
		}
		if int64(len(b)) != r.ContentLength {
			e.inspectionErrors.Add(1)
			if !e.blocking {
				r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(b), original), Closer: original}
				return false, nil
			}
			return false, fmt.Errorf("request body length mismatch")
		}
		r.Body = &replayBody{Reader: bytes.NewReader(b), Closer: original}
		inspected = true
		if interruption, _, err = tx.WriteRequestBody(b); err != nil {
			e.inspectionErrors.Add(1)
			if !e.blocking {
				return false, nil
			}
			return false, err
		}
	}
	if interruption == nil {
		var err error
		interruption, err = tx.ProcessRequestBody()
		if err != nil {
			e.inspectionErrors.Add(1)
			if !e.blocking {
				return false, nil
			}
			return false, err
		}
	}
	if inspected {
		e.bodyInspected.Add(1)
	}
	// An early interruption can precede CRS score aggregation. Only report an
	// interrupted transaction's score if the threshold evaluation actually ran.
	matches := tx.MatchedRules()
	scoreAvailable := interruption == nil
	for _, m := range matches {
		if m.Rule().ID() == 949110 || m.Rule().ID() == 949111 {
			scoreAvailable = true
		}
	}
	var score, threshold *int
	if scoreAvailable {
		score = transactionNumber(tx, "blocking_inbound_anomaly_score")
		threshold = transactionNumber(tx, "inbound_anomaly_score_threshold")
	}
	// Rule metadata messages are static, unlike matched data and expanded messages.
	blocked := e.blocking && interruption != nil
	for _, m := range matches {
		// Coraza v3 exposes Log on its implementation, though not in the interface.
		// If a future version omits it, omit the match rather than expose nolog data.
		if !isLoggable(m) {
			continue
		}
		if m.Rule().ID() >= 900000 && m.Message() != "" {
			action := "detected"
			if blocked {
				action = "blocked"
			}
			e.add(Event{Time: time.Now().UTC(), RequestID: requestID, ClientIP: client, Route: route, RuleID: m.Rule().ID(), Reason: ruleReason(m.Rule().ID()), Blocked: blocked, BodyInspected: inspected, Action: action, Mode: e.Mode(), AnomalyScore: score, ScoreThreshold: threshold})
		}
	}
	tx.ProcessLogging()
	return blocked, nil
}

// Coraza exposes transaction variables through its experimental plugin API.
// Treat unavailable or malformed values as unknown; never copy request data.
func transactionNumber(tx types.Transaction, name string) *int {
	provider, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok || provider.Variables() == nil || provider.Variables().TX() == nil {
		return nil
	}
	values := provider.Variables().TX().Get(name)
	if len(values) != 1 {
		return nil
	}
	n, err := strconv.Atoi(values[0])
	if err != nil || n < 0 || n > 1000000 {
		return nil
	}
	return &n
}

func isLoggable(match interface{}) bool {
	loggable, ok := match.(interface{ Log() bool })
	return ok && loggable.Log()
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
	if store := LocalStore(); store != nil {
		store.Add(v)
	}
	e.mu.Lock()
	if len(e.events) >= 1000 {
		copy(e.events, e.events[1:])
		e.events = e.events[:999]
	}
	e.events = append(e.events, v)
	e.mu.Unlock()
	emitAuditEvent(v)
}

func (e *Engine) ClearDetectionEvents(includeLegacy bool) ClearCounts {
	e.mu.Lock()
	defer e.mu.Unlock()
	kept := e.events[:0]
	counts := ClearCounts{}
	for _, event := range e.events {
		if !((!includeLegacy && event.Mode == "detection") || (includeLegacy && event.Mode == "" && !event.Blocked)) {
			kept = append(kept, event)
			if event.Mode == "" && !event.Blocked {
				counts.Unknown++
			}
		} else {
			counts.Removed++
		}
	}
	e.events = kept
	return counts
}
func (e *Engine) Events() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Event(nil), e.events...)
}
