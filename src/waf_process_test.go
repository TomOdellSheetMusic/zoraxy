package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/dynamicproxy/waf"
)

// TestWAFProcess uses only synthetic configuration and loopback servers.
// Build tools/waf-prototype/zoraxy-test.exe before running this test on Windows.
func TestWAFProcess(t *testing.T) {
	binary := filepath.Join("..", "tools", "waf-prototype", "zoraxy-test.exe")
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(binary); err != nil {
		t.Skip("build the isolated test executable first")
	}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, err := up.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			typ, b, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(typ, b)
			}
			return
		}
		if r.URL.Path == "/video" {
			if r.Header.Get("Range") != "bytes=2-5" {
				http.Error(w, "range missing", 400)
				return
			}
			w.Header().Set("Content-Range", "bytes 2-5/10")
			w.WriteHeader(206)
			_, _ = w.Write([]byte("2345"))
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Test-Method", r.Method)
		w.Header().Set("X-Test-Depth", r.Header.Get("Depth"))
		_, _ = w.Write(b)
	}))
	defer backend.Close()
	freePort := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		l.Close()
		return p
	}
	proxyPort, adminPort := freePort(), freePort()
	dir := t.TempDir()
	db, err := database.NewDatabase(filepath.Join(dir, "sys.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"settings", "webserv"} {
		if err = db.NewTable(table); err != nil {
			t.Fatal(err)
		}
	}
	for _, setting := range []struct {
		table, key string
		value      any
	}{{"settings", "inbound", proxyPort}, {"settings", "usetls", false}, {"settings", "listenP80", false}, {"webserv", "enabled", false}} {
		if err = db.Write(setting.table, setting.key, setting.value); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	conf := filepath.Join(dir, "conf", "proxy")
	if err = os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct {
		host  string
		block bool
	}{{"detect.test", false}, {"block.test", true}, {"exclude.test", true}, {"nextcloud.test", true}, {"jellyfin.test", true}, {"mode.test", true}} {
		ep := dynamicproxy.GetDefaultProxyEndpoint()
		ep.RootOrMatchingDomain = route.host
		ep.WAFDetectionOnly = true
		ep.WAFBlocking = route.block
		if route.host == "exclude.test" {
			ep.WAFExcludedRuleIDs = []int{942100}
		}
		if route.host == "nextcloud.test" {
			ep.WAFExclusionPreset = "nextcloud"
		}
		if route.host == "jellyfin.test" {
			ep.WAFPathExclusions = []waf.PathExclusion{{RuleID: 930130, Path: "/web/config.json"}}
		}
		if route.host == "mode.test" {
			ep.WAFMode = "blocking"
			ep.WAFDetectionOnly = false
			ep.WAFBlocking = false
		}
		ep.DisableUptimeMonitor = true
		ep.DisableLogging = true
		ep.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: strings.TrimPrefix(backend.URL, "http://"), Weight: 1}}
		raw, err := json.Marshal(ep)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(conf, route.host+".config"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(binary, "-port=127.0.0.1:"+strconv.Itoa(adminPort), "-inbound_bind=127.0.0.1", "-noauth=true", "-mdns=false", "-cfgupgrade=false", "-disable-startup-lookups=true", "-enablelog=false")
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	admin := "http://127.0.0.1:" + strconv.Itoa(adminPort)
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := client.Get(admin + "/api/proxy/list?type=host")
		if err == nil {
			resp.Body.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("isolated management server did not start")
	}
	proxy := "http://127.0.0.1:" + strconv.Itoa(proxyPort)
	ready = false
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(proxyPort), 200*time.Millisecond)
		if err == nil {
			c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("isolated proxy server did not start")
	}
	request := func(host, method, path, body, ct string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, proxy+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = host
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		r.Header.Set("User-Agent", "synthetic-test")
		r.Header.Set("Accept", "*/*")
		if method == "PROPFIND" {
			r.Header.Set("Depth", "1")
		}
		if path == "/video" {
			r.Header.Set("Range", "bytes=2-5")
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	attack := "q=%27+OR+1%3D1--"
	resp := request("detect.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != attack {
		t.Fatalf("detection forwarding: %d %q", resp.StatusCode, data)
	}
	resp = request("block.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("blocking response: %d", resp.StatusCode)
	}
	resp = request("mode.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("explicit stored blocking mode not enforced: %d", resp.StatusCode)
	}
	resp = request("jellyfin.test", "GET", "/web/config.json", "", "")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		detail, _ := client.Get(admin + "/api/proxy/waf/events?route=jellyfin.test")
		if detail != nil {
			data, _ := io.ReadAll(detail.Body)
			detail.Body.Close()
			t.Logf("synthetic events: %s", data)
		}
		t.Fatalf("exact path exclusion not applied: %d", resp.StatusCode)
	}
	resp = request("jellyfin.test", "GET", "/admin/config.json", "", "")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("unrelated path lost protection: %d", resp.StatusCode)
	}
	resp = request("exclude.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != attack {
		t.Fatalf("excluded rule did not allow request: %d", resp.StatusCode)
	}
	resp = request("nextcloud.test", "PROPFIND", "/remote.php/dav/files/test/", "<propfind/>", "application/xml")
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != "<propfind/>" {
		t.Fatalf("Nextcloud preset did not allow WebDAV: %d", resp.StatusCode)
	}
	largeUpload := strings.Repeat("x", 128<<10)
	resp = request("nextcloud.test", "PUT", "/remote.php/dav/files/test/file.bin", largeUpload, "application/octet-stream")
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != largeUpload {
		t.Fatalf("Nextcloud upload changed or blocked: %d", resp.StatusCode)
	}
	resp = request("block.test", "PROPFIND", "/remote.php/dav/files/test/", "<propfind/>", "application/xml")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("preset affected other route: %d", resp.StatusCode)
	}
	resp = request("nextcloud.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("Nextcloud preset allowed SQL injection: %d", resp.StatusCode)
	}
	for _, tc := range []struct{ method, path, body, ct string }{{"PROPFIND", "/remote.php/dav/files/test/", "<propfind/>", "application/xml"}, {"PUT", "/upload", strings.Repeat("x", 128<<10), "application/octet-stream"}} {
		resp = request("detect.test", tc.method, tc.path, tc.body, tc.ct)
		data, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(data) != tc.body || resp.Header.Get("X-Test-Method") != tc.method {
			t.Fatalf("%s forwarding: %d", tc.method, resp.StatusCode)
		}
		if tc.method == "PROPFIND" && resp.Header.Get("X-Test-Depth") != "1" {
			t.Fatal("missing WebDAV Depth")
		}
	}
	resp = request("detect.test", "GET", "/video", "", "")
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || string(data) != "2345" || resp.Header.Get("Content-Range") != "bytes 2-5/10" {
		t.Fatal("range response changed")
	}
	header := http.Header{"Host": []string{"detect.test"}}
	conn, _, err := websocket.DefaultDialer.Dial("ws://127.0.0.1:"+strconv.Itoa(proxyPort)+"/ws", header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, data, err = conn.ReadMessage()
	if err != nil || string(data) != "hello" {
		t.Fatalf("websocket echo: %v", err)
	}
	// Events are persisted in batches, so allow a short time for the writer.
	deadline := time.Now().Add(15 * time.Second)
	for {
		check, err := client.Get(admin + "/api/proxy/waf/events?route=detect.test")
		if err != nil {
			t.Fatal(err)
		}
		var snapshot struct {
			Events []waf.Event `json:"events"`
		}
		err = json.NewDecoder(check.Body).Decode(&snapshot)
		check.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		ready := false
		for _, event := range snapshot.Events {
			if event.RuleID == 942100 {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("persisted WAF event did not appear")
		}
		time.Sleep(50 * time.Millisecond)
	}
	resp, err = client.Get(admin + "/api/proxy/waf/events?route=detect.test")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct {
		Events []struct {
			RuleID  int  `json:"rule_id"`
			Blocked bool `json:"blocked"`
		} `json:"events"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range result.Events {
		if event.RuleID == 942100 && !event.Blocked {
			found = true
		}
	}
	if !found {
		t.Fatal("event API did not return CRS detection")
	}
	resp, err = client.Get(admin + "/api/proxy/waf/events?route=block.test")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	result.Events = nil
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, event := range result.Events {
		if event.RuleID == 942100 && event.Blocked {
			found = true
		}
	}
	if !found {
		t.Fatal("event API did not report blocked request")
	}
	resp, err = client.Get(admin + "/api/proxy/waf/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var overview struct {
		Events []struct {
			Route   string `json:"route"`
			RuleID  int    `json:"rule_id"`
			Blocked bool   `json:"blocked"`
		} `json:"events"`
		Top []struct {
			IP    string `json:"ip"`
			Count int    `json:"count"`
		} `json:"top_ips"`
		Total  int `json:"total"`
		Routes []struct {
			Route          string `json:"route"`
			ConfiguredMode string `json:"configured_mode"`
			EffectiveMode  string `json:"effective_mode"`
		} `json:"routes"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&overview); err != nil {
		t.Fatal(err)
	}
	detected, blocked := false, false
	for _, event := range overview.Events {
		if event.RuleID == 942100 && event.Route == "detect.test" && !event.Blocked {
			detected = true
		}
		if event.RuleID == 942100 && event.Route == "block.test" && event.Blocked {
			blocked = true
		}
	}
	if !detected || !blocked || len(overview.Top) == 0 || overview.Total < len(overview.Events) {
		t.Fatalf("incomplete all-routes overview: %+v", overview)
	}
	statusFound := false
	for _, route := range overview.Routes {
		if route.Route == "block.test" && route.ConfiguredMode == "blocking" && route.EffectiveMode == "blocking" {
			statusFound = true
		}
	}
	if !statusFound {
		t.Fatalf("missing effective blocking route: %+v", overview.Routes)
	}
	jar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Timeout: 5 * time.Second, Jar: jar}
	page, err := adminClient.Get(admin + "/index.html")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	token := regexp.MustCompile(`name="zoraxy.csrf.Token" content="([^"]+)"`).FindSubmatch(pageBody)
	if len(token) != 2 {
		t.Fatal("management page did not provide a CSRF token")
	}
	if !strings.Contains(string(pageBody), `tag="wafsecurity"`) {
		t.Fatal("security navigation missing WAF tab")
	}
	component, err := adminClient.Get(admin + "/components/wafsecurity.html")
	if err != nil {
		t.Fatal(err)
	}
	componentBody, err := io.ReadAll(component.Body)
	component.Body.Close()
	if err != nil || component.StatusCode != 200 || !strings.Contains(string(componentBody), "Inspection coverage") {
		t.Fatal("WAF dashboard component not served")
	}
	if strings.Index(string(componentBody), "<h3>Route protection</h3>") < strings.Index(string(componentBody), "<h3>Recent rule matches</h3>") {
		t.Fatal("route protection is not below the event list")
	}
	settingsForm := url.Values{"route": {"detect.test"}, "wafMode": {"blocking"}, "wafExclusionPreset": {""}, "wafExcludedRuleIDs": {"930130"}, "wafPathExclusions": {"942100 /search"}}
	unauthorized, err := client.Post(admin+"/api/proxy/waf/settings", "application/x-www-form-urlencoded", strings.NewReader(settingsForm.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	unauthorized.Body.Close()
	if unauthorized.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF protection not enforced: %d", unauthorized.StatusCode)
	}
	saveWAFSettings := func(values url.Values) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest("POST", admin+"/api/proxy/waf/settings", strings.NewReader(values.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", string(token[1]))
		res, err := adminClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return res, body
	}
	settingsResp, settingsBody := saveWAFSettings(settingsForm)
	if settingsResp.StatusCode != 200 {
		t.Fatalf("dashboard save: %d %s", settingsResp.StatusCode, settingsBody)
	}
	var savedStatus struct {
		ConfiguredMode string `json:"configured_mode"`
		EffectiveMode  string `json:"effective_mode"`
	}
	if err = json.Unmarshal(settingsBody, &savedStatus); err != nil || savedStatus.ConfiguredMode != "blocking" || savedStatus.EffectiveMode != "blocking" {
		t.Fatalf("dashboard returned wrong mode: %s %v", settingsBody, err)
	}
	savedBytes, err := os.ReadFile(filepath.Join(conf, "detect.test.config"))
	if err != nil {
		t.Fatal(err)
	}
	var savedRoute dynamicproxy.ProxyEndpoint
	if err = json.Unmarshal(savedBytes, &savedRoute); err != nil {
		t.Fatal(err)
	}
	if savedRoute.WAFMode != "blocking" || !savedRoute.DisableLogging || !savedRoute.DisableUptimeMonitor || len(savedRoute.ActiveOrigins) != 1 || len(savedRoute.WAFExcludedRuleIDs) != 1 || len(savedRoute.WAFPathExclusions) != 1 {
		t.Fatalf("dashboard save lost route settings: %+v", savedRoute)
	}
	resp = request("detect.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("saved path exclusion not applied: %d", resp.StatusCode)
	}
	resp = request("detect.test", "POST", "/other", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("dashboard blocking mode not applied: %d", resp.StatusCode)
	}
	settingsForm.Set("wafExcludedRuleIDs", "949110")
	invalid, _ := saveWAFSettings(settingsForm)
	if invalid.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid exclusion accepted: %d", invalid.StatusCode)
	}
	afterInvalid, err := os.ReadFile(filepath.Join(conf, "detect.test.config"))
	if err != nil || !bytes.Equal(afterInvalid, savedBytes) {
		t.Fatal("invalid dashboard settings changed stored route")
	}
	settingsForm.Set("route", "/")
	settingsForm.Set("wafMode", "detection")
	settingsForm.Set("wafExcludedRuleIDs", "")
	settingsForm.Set("wafPathExclusions", "")
	rootSaved, rootBody := saveWAFSettings(settingsForm)
	if rootSaved.StatusCode != 200 {
		t.Fatalf("default route WAF save: %d %s", rootSaved.StatusCode, rootBody)
	}
	saveMode := func(mode string) {
		t.Helper()
		form := url.Values{"rootname": {"nextcloud.test"}, "wafMode": {mode}, "wafExclusionPreset": {"nextcloud"}, "dutm": {"true"}}
		req, err := http.NewRequest("POST", admin+"/api/proxy/edit", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-CSRF-Token", string(token[1]))
		res, err := adminClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || strings.Contains(string(body), `"error"`) {
			t.Fatalf("save mode failed: %d %s", res.StatusCode, body)
		}
		raw, err := os.ReadFile(filepath.Join(conf, "nextcloud.test.config"))
		if err != nil {
			t.Fatal(err)
		}
		var ep dynamicproxy.ProxyEndpoint
		if err = json.Unmarshal(raw, &ep); err != nil || ep.WAFMode != mode {
			t.Fatalf("stored mode %q: %v", ep.WAFMode, err)
		}
	}
	saveMode("detection")
	resp = request("nextcloud.test", "PROPFIND", "/remote.php/dav/files/test/", "<propfind/>", "application/xml")
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != "<propfind/>" {
		t.Fatal("detection-only WebDAV failed")
	}
	resp = request("nextcloud.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("saved detection mode ineffective: %d", resp.StatusCode)
	}
	saveMode("blocking")
	resp = request("nextcloud.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("saved blocking mode ineffective: %d", resp.StatusCode)
	}
	// Restart the isolated process and verify the persisted route creates a
	// blocking engine. The test owns this process and its temporary directory.
	args := append([]string(nil), cmd.Args[1:]...)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	cmd = exec.Command(binary, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(20 * time.Second)
	ready = false
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(proxyPort), 200*time.Millisecond)
		if err == nil {
			c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("isolated proxy did not restart")
	}
	resp = request("nextcloud.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("reloaded blocking mode ineffective: %d", resp.StatusCode)
	}
	resp = request("detect.test", "POST", "/other", attack, "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("dashboard settings not restored after restart: %d", resp.StatusCode)
	}
}
