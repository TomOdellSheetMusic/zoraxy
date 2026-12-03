package waf

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("synthetic read error") }
func (failingBody) Close() error             { return nil }

func TestBodyReadError(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "http://example.test/", strings.NewReader("x"))
	r.Header.Set("Content-Type", "application/json")
	r.Body = failingBody{}
	if _, err = e.Inspect(r, "192.0.2.1", "example.test"); err == nil {
		t.Fatal("expected body read error")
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
		if !blocking && (len(e.Events()) != 1 || !strings.Contains(e.Events()[0].Reason, "skipped")) {
			t.Fatal("missing skipped inspection event")
		}
	}
}
