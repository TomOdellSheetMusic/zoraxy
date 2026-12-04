package waf

import (
	"net/http/httptest"
	"testing"
)

func TestNoLogRulesDoNotBecomeAlerts(t *testing.T) {
	e, err := New(Config{})
	if err != nil { t.Fatal(err) }
	r := httptest.NewRequest("GET", "http://example.test/?q=1%27%20OR%201%3D1--", nil)
	if _, err := e.Inspect(r, "192.0.2.1", "example.test"); err != nil { t.Fatal(err) }
	foundAttack := false
	for _, event := range e.Events() {
		if event.RuleID == 901340 { t.Fatal("nolog initialization rule shown as an alert") }
		if event.RuleID == 942100 { foundAttack = true }
	}
	if !foundAttack { t.Fatal("expected SQL injection alert was lost") }
}
