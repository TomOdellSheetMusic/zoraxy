package dpcore

import (
	"bytes"
	"errors"
	"testing"
)

type shortPayloadWriter struct{}

func (shortPayloadWriter) Write(p []byte) (int, error) { return 2, errors.New("partial write") }

func TestPayloadWriterCountsSuccessfulBytes(t *testing.T) {
	var upload, download int
	count := func(up bool, n int) {
		if up {
			upload += n
		} else {
			download += n
		}
	}
	var dst bytes.Buffer
	payloadWriter{Writer: &dst, count: count, upload: true}.Write([]byte("upload"))
	payloadWriter{Writer: shortPayloadWriter{}, count: count}.Write([]byte("download"))
	if upload != 6 || download != 2 {
		t.Fatalf("upload = %d, download = %d", upload, download)
	}
}
