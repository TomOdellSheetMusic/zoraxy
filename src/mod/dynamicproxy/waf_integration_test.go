package dynamicproxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
	"imuslab.com/zoraxy/mod/access"
	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/dynamicproxy/redirection"
	"imuslab.com/zoraxy/mod/dynamicproxy/waf"
	"imuslab.com/zoraxy/mod/info/logger"
)

func TestWAFProxySyntheticTraffic(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/socket" {
			c, err := up.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			kind, b, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(kind, b)
			}
			return
		}
		if r.URL.Path == "/video" {
			if r.Header.Get("Range") != "bytes=2-5" {
				http.Error(w, "missing range", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Range", "bytes 2-5/10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("2345"))
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Backend-Method", r.Method)
		w.Header().Set("X-Backend-Depth", r.Header.Get("Depth"))
		_, _ = w.Write(b)
	}))
	defer backend.Close()
	router := &Router{Option: &RouterOption{AccessController: &access.Controller{DefaultAccessRule: &access.AccessRule{ID: "default"}}}}
	log, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	redirects, err := redirection.NewRuleTable(t.TempDir(), false, false, log)
	if err != nil {
		t.Fatal(err)
	}
	router.Option.Logger = log
	router.Option.RedirectRuleTable = redirects
	router.ProxyEndpoints = &sync.Map{}
	router.loadBalancer = loadbalance.NewLoadBalancer(&loadbalance.Options{Logger: log})
	endpoint := &ProxyEndpoint{ProxyType: ProxyTypeHost, RootOrMatchingDomain: "test.example", AuthenticationProvider: &AuthenticationProvider{}, WAFDetectionOnly: true, DisableLogging: true, ActiveOrigins: []*loadbalance.Upstream{{OriginIpOrDomain: strings.TrimPrefix(backend.URL, "http://"), Weight: 1}}}
	if _, err = router.PrepareProxyRoute(endpoint); err != nil {
		t.Fatal(err)
	}
	if err = router.AddProxyRouteToRuntime(endpoint); err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(&ProxyHandler{Parent: router})
	defer proxy.Close()
	send := func(t *testing.T, method, path, body, ct string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, proxy.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "test.example"
		req.Header.Set("Content-Type", ct)
		req.Header.Set("User-Agent", "test-client")
		if method == "PROPFIND" {
			req.Header.Set("Depth", "1")
		}
		if path == "/video" {
			req.Header.Set("Range", "bytes=2-5")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, tc := range []struct{ name, method, path, body, ct string }{{"attack", "POST", "/search", "q=%27+OR+1%3D1--", "application/x-www-form-urlencoded"}, {"dav", "PROPFIND", "/remote.php/dav/files/test/", "<propfind/>", "application/xml"}, {"upload", "PUT", "/remote.php/dav/files/test/file.bin", strings.Repeat("x", 128<<10), "application/octet-stream"}} {
		t.Run(tc.name, func(t *testing.T) {
			resp := send(t, tc.method, tc.path, tc.body, tc.ct)
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 || string(b) != tc.body || resp.Header.Get("X-Backend-Method") != tc.method {
				t.Fatalf("proxy response %d length %d", resp.StatusCode, len(b))
			}
			if tc.name == "dav" && resp.Header.Get("X-Backend-Depth") != "1" {
				t.Fatal("WebDAV depth lost")
			}
		})
	}
	found := false
	for _, event := range endpoint.wafEngine.Events() {
		if event.RuleID == 942100 && !event.Blocked {
			found = true
		}
	}
	if !found {
		t.Fatal("missing CRS detection")
	}
	resp := send(t, "GET", "/video", "", "")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || !bytes.Equal(b, []byte("2345")) || resp.Header.Get("Content-Range") != "bytes 2-5/10" {
		t.Fatal("range response changed")
	}
	header := http.Header{"Host": []string{"test.example"}}
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(proxy.URL, "http")+"/socket", header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, data, err := conn.ReadMessage()
	if err != nil || string(data) != "hello" {
		t.Fatal(fmt.Sprint("websocket echo: ", err))
	}
	conn.Close()
	engine, err := waf.New(waf.Config{Blocking: true})
	if err != nil {
		t.Fatal(err)
	}
	endpoint.wafEngine = engine
	resp = send(t, "POST", "/search", "q=%27+OR+1%3D1--", "application/x-www-form-urlencoded")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("blocking response: %d", resp.StatusCode)
	}
	endpoint.AuthenticationProvider = &AuthenticationProvider{AuthMethod: AuthMethodBasic, BasicAuthCredentials: []*BasicAuthCredentials{{Username: "test", PasswordHash: auth.Hash("synthetic-password")}}}
	resp = send(t, "GET", "/auth", "", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing basic auth response: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", proxy.URL+"/auth", nil)
	req.Host = "test.example"
	req.SetBasicAuth("test", "synthetic-password")
	req.Header.Set("User-Agent", "test-client")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid basic auth response: %d", resp.StatusCode)
	}
}
