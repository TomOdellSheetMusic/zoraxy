# Experimental Zoraxy integration

This checkout contains an experimental integration. Do not deploy it without
further review and testing. Host-route settings expose Coraza CRS, with
detection-only as the initial setting and optional blocking.
It inspects after Zoraxy authentication on the main host route and the separate
plain-HTTP host path and root proxy/static forwarding path. Special routes and
redirects are not covered.
The engine uses embedded Coraza/CRS and keeps up to 1,000 minimal events in
memory per route and are shown in the authenticated route editor, the HTTP
Proxy overview, and the Security → Web Application Firewall tab. The Security
tab displays configured and effective route modes, inspection coverage, top
clients and filterable recent events. Its Route protection section can update
the WAF mode, application package, rule-ID exclusions and exact-path exclusions
for host routes and the default route without replacing unrelated route fields.
Save all applies changed routes individually; successful saves remain applied
if another route fails, and failed edits remain available for correction.
Top IP counts are distinct requests with at least one match; a request can have
multiple event rows. Events are not persisted and are lost when a route is
reloaded or the process restarts. Rule-ID exclusions disable each listed rule
for the entire route. Exact path/rule exclusions are available; field-level
exclusions are not implemented. Durable storage is not implemented. The all-routes overview shows
at most the latest 1,000 retained events, while top IP counts cover all events
currently retained by the active routes.

Each host route can opt into one official application exclusion plugin:
Nextcloud, WordPress, Drupal, DokuWiki, phpBB, phpMyAdmin, cPanel, or XenForo.
None is enabled by default. The plugins are embedded in the binary from
`github.com/corazawaf/coraza-coreruleset/plugins` v0.1.0 (Nextcloud v1.7.1,
WordPress v1.2.0, phpMyAdmin v1.1.0; the other included plugins are v1.0.0).
Review and update these pinned versions with Coraza/CRS. The selected package
affects the entire host route, including virtual directories, so use a separate
host route for other applications. No official Jellyfin exclusion plugin is
included. The Nextcloud preset has only synthetic WebDAV and attack coverage;
its various real Nextcloud applications and clients have not been tested here.
The upstream iOS upload workaround remains at its default disabled setting.

Only known-length form or JSON bodies up to 256 KiB are buffered for inspection;
other bodies are forwarded without inspection. A maximum of 16 concurrent
inspections is allowed per engine; exhaustion increments a coverage counter and
skips inspection in detection mode, and returns HTTP 503 in blocking mode.
Body-read and inspection errors are counted: detection mode passes on the
original body stream, while blocking mode returns HTTP 503. A client stream
that already failed remains failed. Slow small bodies can occupy those slots. These choices need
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

## Routing, trust and updates

Special routes (including ACME) and redirects precede host routing and bypass
the WAF. Host access control, exploit filtering, rate limits, CAPTCHA and all
authentication providers run before it; traffic they handle is not inspected.
Main host requests then pass the WAF before plugin capture, virtual directories,
WebSocket upgrades and normal upstream forwarding. The separate plain-HTTP
path runs the WAF after authentication before virtual-directory and upstream
forwarding. Root proxy/static forwarding has an independent WAF call. These
paths do not cover response bodies. Runtime counters are per-engine and reset on
route reload; they cannot be used as durable audit records.

WAF rule events are also kept in `waf-events.db` under the configuration
directory. The separate bbolt database stores only the event fields (including
client IP, route, rule, action and available scores), not bodies, headers or
URLs. Writes are batched every 10 seconds or 256 events; a bounded queue drops
events instead of delaying proxy requests, and the dashboard reports drops or
write errors. Up to 10 seconds of unflushed events can be lost on abrupt termination. The dashboard
shows at most 30 days and 10,000 retained rule events; older records are removed
on subsequent writes. bbolt reuses free pages but its file need not shrink and
has no strict byte-size limit; deletion is not secure erasure. The file is
created with mode 0600 where supported; on Windows, protect the configuration
directory with appropriate filesystem ACLs. Restricted administrative access
to the Zoraxy interface is also required.

New events record whether the route was in detection or blocking mode. The
dashboard can clear detection-mode history without clearing blocking-mode or
legacy events, whose mode is unknown. A separate action can clear old unblocked
events, which may include matches from blocking-mode routes. The WAF does not ban IPs and does not send
detection-only events to its optional syslog feed. Clearing local history does
not remove existing bans or previously exported logs from external systems.

Events use the access controller's client-IP resolver: untrusted direct peers
cannot supply the IP in forwarding headers. When a trusted upstream is enabled,
it must sanitize or replace forwarded headers: the existing resolver takes the
first forwarded address and does not validate every hop in a proxy chain.

Pinned components: Coraza v3.6.0, CRS v4.22.0, and the CRS plugin bundle
v0.1.0; exact upstream plugin versions are listed above. To update, review the
release notes and plugin compatibility, pin explicit Go module versions,
review the dependency and license diff, and run the WAF, routing and isolated
process tests plus application-specific tests in detection-only mode. Verify
that `nolog` is still exposed by Coraza before enabling any new version. Do not
copy production events, credentials, or configuration into test fixtures.
