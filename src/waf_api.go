package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/waf"
)

func parseWAFExcludedRules(r *http.Request) ([]int, error) {
	raw := strings.TrimSpace(r.FormValue("wafExcludedRuleIDs"))
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 100 {
		return nil, fmt.Errorf("at most 100 rule exclusions are allowed")
	}
	ids := make([]int, 0, len(parts))
	seen := map[int]bool{}
	for _, part := range parts {
		id, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || id < 900000 || id > 999999 {
			return nil, fmt.Errorf("invalid CRS rule ID %q", part)
		}
		if !seen[id] {
			ids = append(ids, id)
			seen[id] = true
		}
	}
	return ids, nil
}

// HandleWAFEvents is registered with the authenticated management router.
func HandleWAFEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if dynamicProxyRouter == nil {
		http.Error(w, "proxy unavailable", http.StatusServiceUnavailable)
		return
	}
	events := []waf.Event{}
	route := r.URL.Query().Get("route")
	if route != "" {
		endpoint, err := dynamicProxyRouter.LoadProxy(route)
		if err != nil {
			http.Error(w, "route not found", http.StatusNotFound)
			return
		}
		events = endpoint.WAFEvents()
	} else {
		seen := map[*dynamicproxy.ProxyEndpoint]bool{}
		add := func(endpoint *dynamicproxy.ProxyEndpoint) {
			if endpoint != nil && !seen[endpoint] {
				seen[endpoint] = true
				events = append(events, endpoint.WAFEvents()...)
			}
		}
		for _, endpoint := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
			add(endpoint)
		}
		add(dynamicProxyRouter.Root)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	type ipCount struct {
		IP    string `json:"ip"`
		Count int    `json:"count"`
	}
	counts := map[string]int{}
	for _, event := range events {
		if event.RuleID != 0 && event.ClientIP != "" {
			counts[event.ClientIP]++
		}
	}
	top := make([]ipCount, 0, len(counts))
	for ip, count := range counts {
		top = append(top, ipCount{ip, count})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Count == top[j].Count {
			return top[i].IP < top[j].IP
		}
		return top[i].Count > top[j].Count
	})
	if len(top) > 10 {
		top = top[:10]
	}
	total := len(events)
	if len(events) > 1000 {
		events = events[len(events)-1000:]
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Events []waf.Event `json:"events"`
		Top    []ipCount   `json:"top_ips"`
		Total  int         `json:"total"`
	}{events, top, total})
}
