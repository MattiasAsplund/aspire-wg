package gateway

import (
	"io"
	"net"
)

// Splice copies between a and b until both directions have ended, then closes
// both. A direction that ends cleanly is closed for writing only, so that the
// other can finish. activity, if given, is called as data arrives.
func Splice(a, b net.Conn, activity func()) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		var r io.Reader = src
		if activity != nil {
			r = activeReader{src, activity}
		}
		_, err := io.Copy(dst, r)
		half, canHalf := dst.(interface{ CloseWrite() error })
		if err != nil || !canHalf || half.CloseWrite() != nil {
			a.Close()
			b.Close()
		}
		done <- struct{}{}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}

type activeReader struct {
	r        io.Reader
	activity func()
}

func (a activeReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.activity()
	}
	return n, err
}
