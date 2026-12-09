package waf

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("synthetic read error") }
func (failingBody) Close() error             { return nil }

type partialFailure struct{ read bool }

func (p *partialFailure) Read(b []byte) (int, error) {
	if !p.read {
		p.read = true
		return copy(b, "abc"), nil
	}
	return 0, errors.New("synthetic failure")
}
func (*partialFailure) Close() error { return nil }

func TestBodyReadError(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader("x"))
	r.Header.Set("Content-Type", "application/json")
	r.Body = failingBody{}
	if blocked, err := e.Inspect(r, "192.0.2.1", "example.test"); err != nil || blocked {
		t.Fatalf("detection must pass read failure: %v", err)
	}
	if _, err = io.ReadAll(r.Body); err == nil {
		t.Fatal("original read error was hidden")
	}
	if e.Stats().InspectionErrors != 1 || len(e.Events()) != 0 {
		t.Fatal("missing inspection failure counter")
	}
	blocking, err := New(Config{Blocking: true})
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("POST", "http://example.test/", strings.NewReader("x"))
	r.Header.Set("Content-Type", "application/json")
	r.Body = failingBody{}
	if _, err = blocking.Inspect(r, "192.0.2.1", "example.test"); err == nil {
		t.Fatal("blocking mode must report read failure")
	}
	r = httptest.NewRequest("POST", "http://example.test/", strings.NewReader("abcdef"))
	r.Header.Set("Content-Type", "application/json")
	r.Body = &partialFailure{}
	if blocked, err := e.Inspect(r, "192.0.2.1", "example.test"); err != nil || blocked {
		t.Fatal("detection rejected partial read")
	}
	b, err := io.ReadAll(r.Body)
	if string(b) != "abc" || err == nil {
		t.Fatalf("partial body not replayed: %q %v", b, err)
	}
}

func TestDetectionAndBodyReplay(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	body := "q=%27+OR+1%3D1--"
	r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Content-Length", "16")
	r.Header.Set("User-Agent", "test")
	if _, err = e.Inspect(r, "192.0.2.1", "example.test"); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r.Body)
	if err != nil || string(b) != body {
		t.Fatalf("body changed: %q, %v", b, err)
	}
	found := false
	for _, event := range e.Events() {
		if event.RuleID == 942100 && !event.Blocked && event.ClientIP == "192.0.2.1" && event.BodyInspected {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing CRS detection: %+v", e.Events())
	}
}

func TestCRSAnomalyScore(t *testing.T) {
	for _, blocking := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocking=%t", blocking), func(t *testing.T) {
			e, err := New(Config{Blocking: blocking})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader("q=%27+OR+1%3D1--"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("User-Agent", "test")
			blocked, err := e.Inspect(r, "192.0.2.1", "example.test")
			if err != nil || blocked != blocking {
				t.Fatalf("blocked=%v err=%v", blocked, err)
			}
			found := false
			for _, event := range e.Events() {
				if event.RuleID != 949110 {
					continue
				}
				found = true
				wantMode := "detection"
				if blocking {
					wantMode = "blocking"
				}
				if event.Mode != wantMode {
					t.Fatalf("mode = %q, want %q", event.Mode, wantMode)
				}
				if event.AnomalyScore == nil || event.ScoreThreshold == nil || *event.ScoreThreshold != 5 || *event.AnomalyScore < *event.ScoreThreshold {
					t.Fatalf("incorrect CRS score: %+v", event)
				}
			}
			if !found {
				t.Fatal("missing threshold event")
			}
		})
	}
}

func TestClearInMemoryDetectionEvents(t *testing.T) {
	e := &Engine{events: []Event{{Mode: "detection"}, {Mode: "blocking"}, {}}}
	e.ClearDetectionEvents(false)
	got := e.Events()
	if len(got) != 2 || got[0].Mode != "blocking" || got[1].Mode != "" {
		t.Fatalf("unexpected remaining events: %+v", got)
	}
}
func TestLargeAndUnknownBodiesUntouched(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{-1, maxBody + 1} {
		body := strings.Repeat("x", maxBody+1)
		r := httptest.NewRequest("PUT", "http://example.test/", strings.NewReader(body))
		r.ContentLength = size
		r.Header.Set("Content-Type", "application/json")
		if _, err = e.Inspect(r, "192.0.2.1", "example.test"); err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != body {
			t.Fatal("body changed")
		}
	}
	if e.Stats().BodySkipped != 2 {
		t.Fatalf("missing body coverage counts: %+v", e.Stats())
	}
}

func TestBodyInspectionLimitAndReplay(t *testing.T) {
	for _, contentType := range []string{"application/json", "application/x-www-form-urlencoded"} {
		for _, size := range []int{64<<10 + 1, maxBody, maxBody + 1} {
			t.Run(fmt.Sprintf("%s/%d", contentType, size), func(t *testing.T) {
				e, err := New()
				if err != nil {
					t.Fatal(err)
				}
				body := "{\"data\":\"" + strings.Repeat("x", size-11) + "\"}"
				if contentType != "application/json" {
					body = "data=" + strings.Repeat("x", size-5)
				}
				r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader(body))
				r.Header.Set("Content-Type", contentType)
				if _, err := e.Inspect(r, "192.0.2.1", "example.test"); err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(r.Body)
				if err != nil || string(got) != body {
					t.Fatalf("body changed: %v", err)
				}
				stats := e.Stats()
				if size <= maxBody && (stats.BodyInspected != 1 || stats.BodySkipped != 0) {
					t.Fatalf("body not inspected: %+v", stats)
				}
				if size > maxBody && (stats.BodyInspected != 0 || stats.BodySkipped != 1) {
					t.Fatalf("body not skipped: %+v", stats)
				}
			})
		}
	}
}

func TestBlockingAndExclusion(t *testing.T) {
	makeRequest := func() *http.Request {
		r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader("q=%27+OR+1%3D1--"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("User-Agent", "test")
		return r
	}
	blocking, err := New(Config{Blocking: true})
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := blocking.Inspect(makeRequest(), "192.0.2.1", "example.test")
	if err != nil || !blocked {
		t.Fatalf("attack not blocked: %v", err)
	}
	found := false
	for _, e := range blocking.Events() {
		if e.RuleID == 942100 && e.Blocked {
			found = true
		}
	}
	if !found {
		t.Fatal("missing blocked SQL injection event")
	}
	excluded, err := New(Config{Blocking: true, ExcludedRuleIDs: []int{942100}})
	if err != nil {
		t.Fatal(err)
	}
	blocked, err = excluded.Inspect(makeRequest(), "192.0.2.1", "example.test")
	if err != nil || blocked {
		t.Fatalf("excluded match still blocked: %v", err)
	}
	for _, e := range excluded.Events() {
		if e.RuleID == 942100 {
			t.Fatal("excluded rule matched")
		}
	}
}

func TestCapacityPolicy(t *testing.T) {
	for _, blocking := range []bool{false, true} {
		e, err := New(Config{Blocking: blocking})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < cap(e.slots); i++ {
			e.slots <- struct{}{}
		}
		r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader("test"))
		r.Header.Set("Content-Type", "application/json")
		_, err = e.Inspect(r, "192.0.2.1", "example.test")
		if (err != nil) != blocking {
			t.Fatalf("blocking=%t: %v", blocking, err)
		}
		b, _ := io.ReadAll(r.Body)
		if string(b) != "test" {
			t.Fatal("body changed at capacity")
		}
		if !blocking && (len(e.Events()) != 0 || e.Stats().InspectionSkipped != 1) {
			t.Fatal("missing skipped inspection counter")
		}
	}
}

func TestExclusionPluginsLoad(t *testing.T) {
	for name := range presets {
		t.Run(name, func(t *testing.T) {
			if _, err := New(Config{ExclusionPreset: name}); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := New(Config{ExclusionPreset: "../../other"}); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

func TestNextcloudPresetScopedToRoute(t *testing.T) {
	makeRequest := func() *http.Request {
		r := httptest.NewRequest("PROPFIND", "http://example.test/remote.php/dav/files/test/", nil)
		r.Header.Set("User-Agent", "synthetic-test")
		r.Header.Set("Accept", "*/*")
		r.Header.Set("Depth", "1")
		return r
	}
	plain, err := New(Config{Blocking: true})
	if err != nil {
		t.Fatal(err)
	}
	nextcloud, err := New(Config{Blocking: true, ExclusionPreset: "nextcloud"})
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := plain.Inspect(makeRequest(), "192.0.2.1", "ordinary.test")
	if err != nil || !blocked {
		t.Fatalf("ordinary route should detect PROPFIND policy violation: blocked=%t err=%v events=%+v", blocked, err, plain.Events())
	}
	blocked, err = nextcloud.Inspect(makeRequest(), "192.0.2.1", "nextcloud.test")
	if err != nil || blocked {
		t.Fatalf("Nextcloud route should allow WebDAV: blocked=%t err=%v events=%+v", blocked, err, nextcloud.Events())
	}
	r := httptest.NewRequest("POST", "http://example.test/search", strings.NewReader("q=%27+OR+1%3D1--"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "synthetic-test")
	r.Header.Set("Accept", "*/*")
	blocked, err = nextcloud.Inspect(r, "192.0.2.1", "nextcloud.test")
	if err != nil || !blocked {
		t.Fatalf("SQL injection should still be blocked: blocked=%t err=%v", blocked, err)
	}
}

func TestJellyfinConfigPathMatchesRestrictedFileRule(t *testing.T) {
	e, err := New(Config{Blocking: true})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://example.test/web/config.json", nil)
	r.Header.Set("User-Agent", "synthetic-test")
	r.Header.Set("Accept", "*/*")
	blocked, err := e.Inspect(r, "192.0.2.1", "jellyfin.test")
	if err != nil || !blocked {
		t.Fatalf("expected CRS block: blocked=%t error=%v", blocked, err)
	}
	found := false
	for _, event := range e.Events() {
		if event.RuleID == 930130 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected rule 930130, got %+v", e.Events())
	}
}

func TestExactPathExclusionPreservesOtherProtection(t *testing.T) {
	e, err := New(Config{Blocking: true, PathExclusions: []PathExclusion{{RuleID: 930130, Path: "/web/config.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	request := func(path string) *http.Request {
		r := httptest.NewRequest("GET", "http://example.test"+path, nil)
		r.Header.Set("User-Agent", "synthetic-test")
		r.Header.Set("Accept", "*/*")
		return r
	}
	blocked, err := e.Inspect(request("/web/config.json"), "192.0.2.1", "jellyfin.test")
	if err != nil || blocked {
		t.Fatalf("exact exclusion failed: %v", err)
	}
	blocked, err = e.Inspect(request("/admin/config.json"), "192.0.2.1", "jellyfin.test")
	if err != nil || !blocked {
		t.Fatal("other path lost protection")
	}
	blocked, err = e.Inspect(request("/web/config.json?q=%27+OR+1%3D1--"), "192.0.2.1", "jellyfin.test")
	if err != nil || !blocked {
		t.Fatal("other attack detection lost")
	}
	for _, bad := range []PathExclusion{{RuleID: 949110, Path: "/web/config.json"}, {RuleID: 930130, Path: "/\" phase:1"}, {RuleID: 930130, Path: "/x/../config.json"}} {
		if _, err = New(Config{PathExclusions: []PathExclusion{bad}}); err == nil {
			t.Fatalf("unsafe exclusion accepted: %+v", bad)
		}
	}
}
