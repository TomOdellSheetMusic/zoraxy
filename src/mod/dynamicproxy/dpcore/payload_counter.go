package dpcore

import "io"

type payloadCounter struct {
	io.ReadCloser
	count func(int)
}

func (c *payloadCounter) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.count(n)
	}
	return n, err
}

// payloadWriter counts bytes successfully forwarded, including during long tunnels.
type payloadWriter struct {
	io.Writer
	count  func(bool, int)
	upload bool
}

func (w payloadWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if n > 0 && w.count != nil {
		w.count(w.upload, n)
	}
	return n, err
}
