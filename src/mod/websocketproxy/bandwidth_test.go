package websocketproxy

import (
	"github.com/gorilla/websocket"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBandwidthCountsWebSocketTraffic(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		kind, reader, err := conn.NextReader()
		if err != nil {
			return
		}
		writer, err := conn.NextWriter(kind)
		if err != nil {
			return
		}
		io.Copy(writer, reader)
		writer.Close()
	}))
	defer backend.Close()
	target, _ := url.Parse("ws" + strings.TrimPrefix(backend.URL, "http"))
	var upload, download atomic.Int64
	proxy := httptest.NewServer(NewProxy(target, Options{SkipOriginCheck: true, CountPayload: func(up bool, n int) {
		if up {
			upload.Add(int64(n))
		} else {
			download.Add(int64(n))
		}
	}}))
	defer proxy.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(proxy.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	const message = "websocket payload"
	if err := conn.WriteMessage(websocket.TextMessage, []byte(message)); err != nil {
		t.Fatal(err)
	}
	_, data, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != message || upload.Load() != int64(len(message)) || download.Load() != int64(len(message)) {
		t.Fatalf("message %q, upload %d, download %d", data, upload.Load(), download.Load())
	}
}
