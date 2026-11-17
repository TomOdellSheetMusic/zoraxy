package dpcore

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpgradeTunnelCountsBothDirections(t *testing.T) {
	client, proxyClient := net.Pipe()
	proxyBackend, backend := net.Pipe()
	defer client.Close()
	defer backend.Close()
	defer proxyClient.Close()
	defer proxyBackend.Close()
	var upload, download atomic.Int64
	go tunnelUpgradedConnection(proxyClient, proxyBackend, func(up bool, n int) {
		if up {
			upload.Add(int64(n))
		} else {
			download.Add(int64(n))
		}
	})
	client.SetDeadline(time.Now().Add(3 * time.Second))
	backend.SetDeadline(time.Now().Add(3 * time.Second))
	go client.Write([]byte("request"))
	buf := make([]byte, len("request"))
	if _, err := io.ReadFull(backend, buf); err != nil {
		t.Fatal(err)
	}
	go backend.Write([]byte("response"))
	buf = make([]byte, len("response"))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for (upload.Load() != 7 || download.Load() != 8) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if upload.Load() != 7 || download.Load() != 8 {
		t.Fatalf("upload = %d, download = %d", upload.Load(), download.Load())
	}
}
