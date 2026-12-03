package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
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
	}{{"detect.test", false}, {"block.test", true}, {"exclude.test", true}} {
		ep := dynamicproxy.GetDefaultProxyEndpoint()
		ep.RootOrMatchingDomain = route.host
		ep.WAFDetectionOnly = true
		ep.WAFBlocking = route.block
		if route.host == "exclude.test" {
			ep.WAFExcludedRuleIDs = []int{942100}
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
		r.Header.Set("Content-Type", ct)
		r.Header.Set("User-Agent", "synthetic-test")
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
	resp = request("exclude.test", "POST", "/search", attack, "application/x-www-form-urlencoded")
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(data) != attack {
		t.Fatalf("excluded rule did not allow request: %d", resp.StatusCode)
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
		Total int `json:"total"`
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
}
