package dynamicproxy

import (
	"fmt"
	"imuslab.com/zoraxy/mod/dynamicproxy/waf"
	"net/http"
)

// NormalizeWAFMode migrates legacy booleans and rejects unknown modes.
func (endpoint *ProxyEndpoint) NormalizeWAFMode() error {
	mode := endpoint.WAFMode
	if mode == "" {
		mode = "off"
		if endpoint.WAFDetectionOnly {
			mode = "detection"
			if endpoint.WAFBlocking {
				mode = "blocking"
			}
		}
	}
	switch mode {
	case "off":
		endpoint.WAFDetectionOnly = false
		endpoint.WAFBlocking = false
	case "detection":
		endpoint.WAFDetectionOnly = true
		endpoint.WAFBlocking = false
	case "blocking":
		endpoint.WAFDetectionOnly = true
		endpoint.WAFBlocking = true
	default:
		return fmt.Errorf("invalid WAF mode %q", mode)
	}
	endpoint.WAFMode = mode
	return nil
}

// WAFEvents returns a snapshot without request bodies, headers or URLs.
func (endpoint *ProxyEndpoint) WAFEvents() []waf.Event {
	if endpoint.wafEngine == nil {
		return []waf.Event{}
	}
	return endpoint.wafEngine.Events()
}

func (endpoint *ProxyEndpoint) ClearWAFDetectionEvents(includeLegacy bool) waf.ClearCounts {
	if endpoint.wafEngine != nil {
		return endpoint.wafEngine.ClearDetectionEvents(includeLegacy)
	}
	return waf.ClearCounts{}
}

func (endpoint *ProxyEndpoint) WAFStats() waf.Stats {
	if endpoint.wafEngine == nil {
		return waf.Stats{}
	}
	return endpoint.wafEngine.Stats()
}

type WAFRouteStatus struct {
	Route           string              `json:"route"`
	ConfiguredMode  string              `json:"configured_mode"`
	EffectiveMode   string              `json:"effective_mode"`
	Preset          string              `json:"preset"`
	ExcludedRuleIDs []int               `json:"excluded_rule_ids"`
	PathExclusions  []waf.PathExclusion `json:"path_exclusions"`
}

// WAFStatus reports the configured mode separately from the active engine.
func (endpoint *ProxyEndpoint) WAFStatus() WAFRouteStatus {
	configured := endpoint.WAFMode
	if configured == "" {
		configured = "off"
		if endpoint.WAFDetectionOnly {
			configured = "detection"
			if endpoint.WAFBlocking {
				configured = "blocking"
			}
		}
	}
	effective := "off"
	if endpoint.Disabled {
		effective = "route disabled"
	} else if endpoint.ProxyType == ProxyTypeRoot && endpoint.DefaultSiteOption != DefaultSite_InternalStaticWebServer && endpoint.DefaultSiteOption != DefaultSite_ReverseProxy {
		effective = "not applicable"
	} else if endpoint.wafEngine != nil {
		effective = endpoint.wafEngine.Mode()
	} else if configured != "off" {
		effective = "unavailable"
	}
	return WAFRouteStatus{Route: endpoint.RootOrMatchingDomain, ConfiguredMode: configured, EffectiveMode: effective, Preset: endpoint.WAFExclusionPreset, ExcludedRuleIDs: append([]int(nil), endpoint.WAFExcludedRuleIDs...), PathExclusions: append([]waf.PathExclusion(nil), endpoint.WAFPathExclusions...)}
}

// inspectWAF runs after authentication and before forwarding. It is experimental
// and only available for explicitly enabled host routes.
func (h *ProxyHandler) inspectWAF(w http.ResponseWriter, r *http.Request, endpoint *ProxyEndpoint) bool {
	if !endpoint.WAFDetectionOnly {
		return true
	}
	if endpoint.wafEngine == nil {
		http.Error(w, "WAF unavailable", http.StatusServiceUnavailable)
		return false
	}
	blocked, err := endpoint.wafEngine.Inspect(r, h.Parent.GetClientIPForEndpoint(r, endpoint), endpoint.RootOrMatchingDomain)
	if err != nil {
		http.Error(w, "WAF inspection failed", http.StatusServiceUnavailable)
		return false
	}
	if blocked {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}
	return true
}
