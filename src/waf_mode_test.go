package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/waf"
)

func TestWAFModeCompatibilityAndSave(t *testing.T) {
	for _, tc := range []struct {
		enabled, blocking bool
		want              string
	}{{false, false, "off"}, {false, true, "off"}, {true, false, "detection"}, {true, true, "blocking"}} {
		ep := dynamicproxy.ProxyEndpoint{WAFDetectionOnly: tc.enabled, WAFBlocking: tc.blocking}
		if err := ep.NormalizeWAFMode(); err != nil || ep.WAFMode != tc.want {
			t.Fatalf("legacy mode: %+v %v", ep, err)
		}
		raw, err := json.Marshal(ep)
		if err != nil {
			t.Fatal(err)
		}
		var reloaded dynamicproxy.ProxyEndpoint
		if err = json.Unmarshal(raw, &reloaded); err != nil {
			t.Fatal(err)
		}
		if err = reloaded.NormalizeWAFMode(); err != nil || reloaded.WAFMode != tc.want {
			t.Fatalf("reload mode: %+v %v", reloaded, err)
		}
	}
	ep := dynamicproxy.ProxyEndpoint{WAFDetectionOnly: true, WAFBlocking: true, WAFMode: "blocking"}
	request := func(values url.Values) *http.Request {
		r := httptest.NewRequest("POST", "/", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	if err := applyWAFMode(request(url.Values{}), &ep); err != nil || ep.WAFMode != "blocking" {
		t.Fatal("omitted mode changed settings")
	}
	if err := applyWAFMode(request(url.Values{"wafMode": {"detection"}}), &ep); err != nil || ep.WAFBlocking || !ep.WAFDetectionOnly {
		t.Fatal("detection mode not applied")
	}
	if err := applyWAFMode(request(url.Values{"wafMode": {"blocking"}}), &ep); err != nil || !ep.WAFBlocking || !ep.WAFDetectionOnly {
		t.Fatal("blocking mode not applied")
	}
	if err := applyWAFMode(request(url.Values{"wafMode": {"invalid"}}), &ep); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestTopWAFClientsCountsRequests(t *testing.T) {
	events := []waf.Event{{ClientIP: "192.0.2.1", RequestID: "one", RuleID: 930130}, {ClientIP: "192.0.2.1", RequestID: "one", RuleID: 949110}, {ClientIP: "192.0.2.1", RequestID: "two", RuleID: 942100}, {ClientIP: "192.0.2.2", RequestID: "three", RuleID: 930130}, {ClientIP: "192.0.2.2", RequestID: "notice", RuleID: 0}}
	top := topWAFClients(events)
	if len(top) != 2 || top[0].IP != "192.0.2.1" || top[0].Count != 2 || top[1].Count != 1 {
		t.Fatalf("unexpected counts: %+v", top)
	}
}

func TestWAFRuleExclusions(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  string
	}{
		{"930130, 942100, 930130", ""},
		{"949110", "anomaly score"},
		{"949111", "anomaly score"},
		{"not-a-rule", "invalid CRS rule ID"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"wafExcludedRuleIDs": {tc.input}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ids, err := parseWAFExcludedRules(r)
		if tc.want == "" {
			if err != nil || len(ids) != 2 || ids[0] != 930130 || ids[1] != 942100 {
				t.Fatalf("%q: ids=%v err=%v", tc.input, ids, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: expected %q, got %v", tc.input, tc.want, err)
		}
	}
}
