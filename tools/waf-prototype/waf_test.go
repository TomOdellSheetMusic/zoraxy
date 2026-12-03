package wafprototype

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// This deliberately isolated harness is not wired into Zoraxy.
func newWAF(t *testing.T, mode string, exclude int) coraza.WAF {
	t.Helper()
	cfg := coraza.NewWAFConfig().WithRootFS(portableFS{coreruleset.FS}).
		WithDirectivesFromFile("@coraza.conf-recommended").
		WithDirectives("SecAuditEngine Off\nSecRuleEngine " + mode).
		WithDirectivesFromFile("@crs-setup.conf.example")
	entries, err := fs.ReadDir(coreruleset.FS, "@owasp_crs")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".conf") {
			cfg = cfg.WithDirectivesFromFile("@owasp_crs/" + entry.Name())
		}
	}
	if exclude != 0 {
		cfg = cfg.WithDirectives(fmt.Sprintf("SecRuleRemoveById %d", exclude))
	}
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return waf
}

type event struct {
	id      int
	reason  string
	blocked bool
}

type portableFS struct{ fs.FS }

func (p portableFS) Open(name string) (fs.File, error) {
	return p.FS.Open(strings.ReplaceAll(name, `\`, `/`))
}

// Bounded known-size bodies are replayed exactly. Unknown or larger bodies are
// deliberately not read here; production would need an explicit policy/UI.
func inspect(waf coraza.WAF, r *http.Request, max int64) ([]event, *types.Interruption, error) {
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 1234, "127.0.0.1", 80)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	for k, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(k, v)
		}
	}
	interruption := tx.ProcessRequestHeaders()
	if interruption == nil && r.Body != nil && r.ContentLength >= 0 && r.ContentLength <= max {
		b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
		if err != nil {
			return nil, nil, err
		}
		if int64(len(b)) > max {
			return nil, nil, fmt.Errorf("body exceeds declared size limit")
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		interruption, _, err = tx.WriteRequestBody(b)
		if err != nil {
			return nil, nil, err
		}
	}
	if interruption == nil {
		var err error
		interruption, err = tx.ProcessRequestBody()
		if err != nil {
			return nil, nil, err
		}
	}
	events := []event{}
	for _, m := range tx.MatchedRules() {
		if m.Rule().ID() >= 900000 && m.Message() != "" {
			events = append(events, event{m.Rule().ID(), m.Message(), interruption != nil})
		}
	}
	tx.ProcessLogging()
	return events, interruption, nil
}

func request(body string) *http.Request {
	r := httptest.NewRequest("POST", "http://example.test/search", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Content-Length", fmt.Sprint(len(body)))
	r.Header.Set("User-Agent", "prototype-test")
	r.Header.Set("Accept", "*/*")
	return r
}

func TestCRSDetectionReplayAndBlocking(t *testing.T) {
	body := "q=%27+OR+1%3D1--"
	for _, mode := range []string{"DetectionOnly", "On"} {
		t.Run(mode, func(t *testing.T) {
			waf := newWAF(t, mode, 0)
			r := request(body)
			events, interrupt, err := inspect(waf, r, 4096)
			if err != nil {
				t.Fatal(err)
			}
			if len(events) == 0 {
				t.Fatal("expected actual CRS matches")
			}
			if (interrupt != nil) != (mode == "On") {
				t.Fatalf("unexpected interruption: %v; events: %+v", interrupt, events)
			}
			if interrupt == nil {
				backend := httptest.NewRecorder()
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); fmt.Fprint(w, string(b)) }).ServeHTTP(backend, r)
				if backend.Body.String() != body {
					t.Fatalf("body changed: %q", backend.Body.String())
				}
			}
			t.Logf("CRS matches: %+v", events)
		})
	}
}

func TestLegitimateAndExclusion(t *testing.T) {
	waf := newWAF(t, "DetectionOnly", 0)
	events, _, err := inspect(waf, request("q=hello+world"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) > 0 {
		t.Fatalf("unexpected matches: %+v", events)
	}
	events, _, err = inspect(waf, request("q=%27+OR+1%3D1--"), 4096)
	if err != nil || len(events) == 0 {
		t.Fatalf("no match: %v", err)
	}
	id := events[0].id
	excluded := newWAF(t, "DetectionOnly", id)
	events, _, err = inspect(excluded, request("q=%27+OR+1%3D1--"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.id == id {
			t.Fatalf("excluded rule matched: %d", id)
		}
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, fmt.Errorf("synthetic read error") }
func (brokenReader) Close() error             { return nil }
func TestBodyErrorsAndOversize(t *testing.T) {
	waf := newWAF(t, "DetectionOnly", 0)
	r := request("hello")
	r.Body = brokenReader{}
	if _, _, err := inspect(waf, r, 10); err == nil {
		t.Fatal("expected read error")
	}
	r = request("123456789")
	_, _, err := inspect(waf, r, 4)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil || string(b) != "123456789" {
		t.Fatalf("oversize body changed: %q %v", b, err)
	}
}
