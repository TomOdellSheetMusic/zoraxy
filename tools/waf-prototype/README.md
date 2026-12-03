# Isolated Coraza / CRS experiment

This is a test harness, not a Zoraxy integration or a deployable firewall. It
does not modify Zoraxy's dependencies, configuration, request pipeline or UI.
Run `go test -v ./...` in this directory. The pinned versions are Coraza 3.6.0
and embedded CRS 4.22.0; review and update them before further development.
The test backend is an in-memory HTTP handler and all requests are synthetic.

The tests demonstrate CRS SQL injection rule 942100, detection-only replay,
blocking interruption, a harmless form, a per-engine rule-ID exclusion,
body read errors, and an untouched oversized body. They do not prove that the
blocking interruption is correctly translated into a Zoraxy HTTP response.
Event records here are test-only and omit client IP, route and time; they are
not persisted or displayed. No HTTP listener or external logging is created.

The harness buffers only bodies with a known declared length within its test
limit. Larger and unknown-length bodies pass without body inspection; this is
not suitable as an unannounced production policy. Read errors are returned.
It does not enforce a global concurrency/memory budget, deal with slow bodies,
or test streaming, chunked requests, multipart files, WebDAV, WebSockets,
authentication, actual proxy forwarding, response inspection, or malformed
HTTP. It has not been tested with Nextcloud or Jellyfin. Exclusions remove an
entire rule for the WAF instance, not a specific field or path. The filtering
of events by nonempty rule message is only for this experiment and requires a
proper structured logging design before use.

## Integration findings and next steps

`Server.go` handles special routes and redirects before matching a host; host
access control, the existing exploit detector, rate limits, CAPTCHA and auth
precede plugin routing and then virtual-directory or host forwarding. Root
site routing is separate. A real integration must decide coverage for each of
these paths, including vdir-specific configuration and trusted client IPs.
The existing detector is a small query/user-agent pattern filter, not CRS.

The dynamic plugin sniff JSON carries request metadata and headers, but no body;
accepting routes the original request to the plugin, while declining continues
plugin routing. It is not an inspect-and-continue WAF hook. In-process Coraza
is the more direct prototype for the requested single proxy; upstream issue
1297 also proposes a separate plugin with a new hook, which would require a
separate design decision and lifecycle/error handling.

Before enabling anything: design route selection and exclusions, safe bounded
body policies and admission control, explicit partial-inspection visibility,
error and fail-open/closed behavior, local bounded event storage and retention,
an authenticated UI with aggregated IP counts, and tests for actual Zoraxy
forwarding and upgrades. Avoid storing matched data, URLs containing secrets,
headers, or bodies in security events. CRS exclusions should be as narrow as
possible and tested against the application. Review Coraza and CRS licenses,
updates and maintenance ownership. Production integration remains unimplemented.

References: https://www.coraza.io/docs/tutorials/coreruleset/ ;
https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/ ;
https://github.com/tobychui/zoraxy/issues/1297
