package dpcore_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy/dpcore"
)

func TestPayloadBandwidthCountsProxyBodies(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Write([]byte("response body"))
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	proxy := dpcore.NewDynamicProxyCore(target, "", &dpcore.DpcoreOptions{})
	var upload, download atomic.Int64
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{ProxyDomain: target.Host, OriginalHost: r.Host, CountPayload: func(up bool, n int) {
			if up {
				upload.Add(int64(n))
			} else {
				download.Add(int64(n))
			}
		}})
	}))
	defer front.Close()
	resp, err := http.Post(front.URL, "text/plain", strings.NewReader("request body"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if upload.Load() != int64(len("request body")) || download.Load() != int64(len("response body")) {
		t.Fatalf("got upload=%d download=%d", upload.Load(), download.Load())
	}
}

func TestPayloadBandwidthCountsUnknownLengthBodyOnce(t *testing.T) {
	const body = "streamed request body"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != body {
			t.Errorf("upstream body = %q, err = %v", got, err)
		}
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	proxy := dpcore.NewDynamicProxyCore(target, "", &dpcore.DpcoreOptions{})
	var upload atomic.Int64
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r, &dpcore.ResponseRewriteRuleSet{ProxyDomain: target.Host, OriginalHost: r.Host, CountPayload: func(up bool, n int) {
			if up {
				upload.Add(int64(n))
			}
		}})
	}))
	defer front.Close()
	req, err := http.NewRequest(http.MethodPost, front.URL, io.NopCloser(strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := upload.Load(); got != int64(len(body)) {
		t.Fatalf("upload count = %d, want %d", got, len(body))
	}
}
