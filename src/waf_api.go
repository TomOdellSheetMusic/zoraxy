package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/waf"
	"imuslab.com/zoraxy/mod/utils"
)

func applyWAFMode(r *http.Request, endpoint *dynamicproxy.ProxyEndpoint) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	if _, ok := r.PostForm["wafMode"]; ok {
		endpoint.WAFMode = r.PostForm.Get("wafMode")
		if endpoint.WAFMode == "" {
			return fmt.Errorf("WAF mode is required")
		}
		return endpoint.NormalizeWAFMode()
	}
	_, enabled := r.PostForm["wafDetectionOnly"]
	_, blocking := r.PostForm["wafBlocking"]
	if enabled || blocking {
		if enabled {
			v, err := utils.PostBool(r, "wafDetectionOnly")
			if err != nil {
				return err
			}
			endpoint.WAFDetectionOnly = v
		}
		if blocking {
			v, err := utils.PostBool(r, "wafBlocking")
			if err != nil {
				return err
			}
			endpoint.WAFBlocking = v
		}
		endpoint.WAFMode = ""
	}
	return endpoint.NormalizeWAFMode()
}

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
		if id == 949110 || id == 949111 {
			return nil, fmt.Errorf("rule %d evaluates the CRS anomaly score and cannot be excluded; exclude the individual matching rule instead", id)
		}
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

func parseWAFPathExclusions(r *http.Request) ([]waf.PathExclusion, error) {
	var exclusions []waf.PathExclusion
	for _, line := range strings.Split(r.FormValue("wafPathExclusions"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("use one rule ID and exact path per line")
		}
		id, err := strconv.Atoi(fields[0])
		if err != nil {
			return nil, fmt.Errorf("invalid rule ID")
		}
		exclusions = append(exclusions, waf.PathExclusion{RuleID: id, Path: fields[1]})
	}
	return exclusions, waf.ValidatePathExclusions(exclusions)
}

// HandleWAFSettings updates only WAF fields on a prepared route. The management
// router provides authentication and CSRF protection.
func HandleWAFSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid settings", http.StatusBadRequest)
		return
	}
	if dynamicProxyRouter == nil {
		http.Error(w, "proxy unavailable", http.StatusServiceUnavailable)
		return
	}
	name := r.PostForm.Get("route")
	if name == "" {
		http.Error(w, "route is required", http.StatusBadRequest)
		return
	}
	var current *dynamicproxy.ProxyEndpoint
	if name == "/" {
		current = dynamicProxyRouter.Root
	} else {
		var err error
		current, err = dynamicProxyRouter.LoadProxy(name)
		if err != nil {
			http.Error(w, "route not found", http.StatusNotFound)
			return
		}
	}
	if current == nil {
		http.Error(w, "route not found", http.StatusNotFound)
		return
	}
	for _, field := range []string{"wafMode", "wafExclusionPreset", "wafExcludedRuleIDs", "wafPathExclusions"} {
		if _, ok := r.PostForm[field]; !ok {
			http.Error(w, "missing WAF setting", http.StatusBadRequest)
			return
		}
	}
	updated := dynamicproxy.CopyEndpoint(current)
	if err := applyWAFMode(r, updated); err != nil {
		http.Error(w, "invalid WAF mode", http.StatusBadRequest)
		return
	}
	preset := strings.TrimSpace(r.PostForm.Get("wafExclusionPreset"))
	if !waf.ValidPreset(preset) {
		http.Error(w, "invalid exclusion package", http.StatusBadRequest)
		return
	}
	updated.WAFExclusionPreset = preset
	ids, err := parseWAFExcludedRules(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated.WAFExcludedRuleIDs = ids
	paths, err := parseWAFPathExclusions(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated.WAFPathExclusions = paths
	prepared, err := dynamicProxyRouter.PrepareProxyRoute(updated)
	if err != nil {
		http.Error(w, "unable to prepare WAF settings", http.StatusBadRequest)
		return
	}
	if len(prepared.ActiveOrigins) > 0 {
		ready := false
		for _, upstream := range prepared.ActiveOrigins {
			if upstream.IsReady() {
				ready = true
				break
			}
		}
		if !ready {
			http.Error(w, "proxy upstream is not ready", http.StatusBadRequest)
			return
		}
	} else if name == "/" {
		http.Error(w, "default site has no ready upstream", http.StatusBadRequest)
		return
	}
	if err = SaveReverseProxyConfig(prepared); err != nil {
		http.Error(w, "unable to save WAF settings", http.StatusInternalServerError)
		return
	}
	if name == "/" {
		err = dynamicProxyRouter.SetProxyRouteAsRoot(prepared)
	} else {
		err = dynamicProxyRouter.AddProxyRouteToRuntime(prepared)
	}
	if err != nil {
		http.Error(w, "unable to apply WAF settings", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(prepared.WAFStatus())
}

// HandleWAFEvents is registered with the authenticated management router.
type wafIPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

func topWAFClients(events []waf.Event) []wafIPCount {
	counts := map[string]int{}
	requests := map[string]bool{}
	for i, event := range events {
		if event.RuleID == 0 || event.ClientIP == "" {
			continue
		}
		id := event.RequestID
		if id == "" {
			id = fmt.Sprintf("legacy-%d", i)
		}
		key := event.ClientIP + "\x00" + id
		if !requests[key] {
			counts[event.ClientIP]++
			requests[key] = true
		}
	}
	top := make([]wafIPCount, 0, len(counts))
	for ip, count := range counts {
		top = append(top, wafIPCount{ip, count})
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
	return top
}

func HandleWAFClearDetections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if dynamicProxyRouter == nil {
		http.Error(w, "proxy unavailable", http.StatusServiceUnavailable)
		return
	}
	counts := waf.ClearCounts{}
	includeLegacy := r.PostFormValue("include_legacy") == "true"
	store := waf.LocalStore()
	if store != nil {
		var err error
		counts, err = store.ClearDetectionEvents(includeLegacy)
		if err != nil {
			http.Error(w, "unable to clear WAF detection history", http.StatusInternalServerError)
			return
		}
	}
	seen := map[*dynamicproxy.ProxyEndpoint]bool{}
	clear := func(endpoint *dynamicproxy.ProxyEndpoint) {
		if endpoint != nil && !seen[endpoint] {
			seen[endpoint] = true
			memoryCounts := endpoint.ClearWAFDetectionEvents(includeLegacy)
			if store == nil {
				counts.Removed += memoryCounts.Removed
				counts.Unknown += memoryCounts.Unknown
			}
		}
	}
	for _, endpoint := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
		clear(endpoint)
	}
	clear(dynamicProxyRouter.Root)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(counts)
}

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
	routes := []dynamicproxy.WAFRouteStatus{}
	stats := waf.Stats{}
	addStats := func(s waf.Stats) {
		stats.Requests += s.Requests
		stats.BodyInspected += s.BodyInspected
		stats.BodySkipped += s.BodySkipped
		stats.InspectionSkipped += s.InspectionSkipped
		stats.InspectionErrors += s.InspectionErrors
	}
	route := r.URL.Query().Get("route")
	if route != "" {
		endpoint, err := dynamicProxyRouter.LoadProxy(route)
		if err != nil {
			http.Error(w, "route not found", http.StatusNotFound)
			return
		}
		events = endpoint.WAFEvents()
		routes = append(routes, endpoint.WAFStatus())
		addStats(endpoint.WAFStats())
	} else {
		seen := map[*dynamicproxy.ProxyEndpoint]bool{}
		add := func(endpoint *dynamicproxy.ProxyEndpoint) {
			if endpoint != nil && !seen[endpoint] {
				seen[endpoint] = true
				events = append(events, endpoint.WAFEvents()...)
				routes = append(routes, endpoint.WAFStatus())
				addStats(endpoint.WAFStats())
			}
		}
		for _, endpoint := range dynamicProxyRouter.GetProxyEndpointsAsMap() {
			add(endpoint)
		}
		add(dynamicProxyRouter.Root)
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Route < routes[j].Route })
	storage := struct {
		Persistent bool   `json:"persistent"`
		Dropped    uint64 `json:"dropped"`
		Errors     uint64 `json:"errors"`
	}{}
	if store := waf.LocalStore(); store != nil {
		storage.Dropped, storage.Errors = store.Dropped(), store.Errors()
		if saved, err := store.Snapshot(time.Now()); err == nil {
			storage.Persistent = true
			events = events[:0]
			for _, event := range saved {
				if route == "" || event.Route == route {
					events = append(events, event)
				}
			}
		} else {
			storage.Errors++
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })
	top := topWAFClients(events)
	total := len(events)
	if len(events) > 1000 {
		events = events[len(events)-1000:]
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Events  []waf.Event                   `json:"events"`
		Top     []wafIPCount                  `json:"top_ips"`
		Total   int                           `json:"total"`
		Stats   waf.Stats                     `json:"inspection"`
		Routes  []dynamicproxy.WAFRouteStatus `json:"routes"`
		Storage any                           `json:"storage"`
	}{events, top, total, stats, routes, storage})
}
