# Experimental Zoraxy integration

This checkout contains an experimental integration. Do not deploy it without
further review and testing. Host-route settings expose Coraza CRS, with
detection-only as the initial setting and optional blocking.
It inspects after Zoraxy authentication on the main host route and the separate
plain-HTTP host path and root proxy/static forwarding path. Special routes and
redirects are not covered.
The engine uses embedded Coraza/CRS and keeps up to 1,000 minimal events in
memory per route and are shown in the authenticated route editor and the HTTP
Proxy page's all-routes WAF overview with top IPs.
Counts are rule matches, not requests. Events are not persisted and are lost
when a route is reloaded or the process restarts. Rule-ID exclusions disable
each listed rule for the entire route; path/field-level exclusions are not yet
supported. Durable storage is not implemented. The all-routes overview shows
at most the latest 1,000 retained events, while top IP counts cover all events
currently retained by the active routes.

Only known-length form or JSON bodies up to 64 KiB are buffered for inspection;
other bodies are forwarded without inspection. A maximum of 16 concurrent
inspections is allowed per engine; exhaustion skips inspection with an event in
detection mode and returns HTTP 503 in blocking mode. A body read or inspection
error also returns HTTP 503. Slow small bodies can occupy those slots. These choices need
further design and load testing before use. The WAF does not inspect response
bodies. CRS detections in WebDAV/streaming requests may be false positives.

`waf_integration_test.go` runs network tests using a synthetic proxy backend
for WebDAV-shaped requests, an upload, a range response and a WebSocket echo.
These are not tests of actual Nextcloud or Jellyfin installations. Consult the
test results from this session before assuming any of those tests passed.
Normal Zoraxy startup performs external plugin-catalogue and public-IP lookups;
the process test disables these startup lookups, disables mDNS, binds the main
TCP listener to loopback, and uses temporary configuration and a local backend.
`-inbound_bind` does not control port 80, secondary listeners, or HTTP/3; the
process test disables them. `waf_process_test.go` exercises the built executable
and requires building `tools/waf-prototype/zoraxy-test.exe` first on Windows.
