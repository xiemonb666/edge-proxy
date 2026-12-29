package main

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// Test framing, not cryptography. tests/frontend.py uses both real handshakes.
func TestECHEnvelope(t *testing.T) {
	secret := bytes.Repeat([]byte{42}, 32)
	config := []byte{0xfe, 0x0d, 0, 5, 1, 2, 3, 4, 5}
	field := func(x []byte) []byte {
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(x))), x...)
	}
	wrap := func(b []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: b})
	}
	body := append(field(secret), field(config)...)
	good := wrap(body)
	k, err := decodeKey(good)
	if err != nil || !bytes.Equal(k.Config, config) || !bytes.Equal(k.PrivateKey, secret) {
		t.Fatal("unexpected key envelope")
	}
	for n := 0; n < len(body); n++ {
		if _, err := decodeKey(wrap(body[:n])); err == nil {
			t.Fatalf("accepted truncated input with %d bytes", n)
		}
	}
	for _, b := range [][]byte{nil, wrap(append(body, 1)), append(good, good...), wrap(field(secret)), []byte("wrong")} {
		if _, err := decodeKey(b); err == nil {
			t.Fatal("malformed key accepted")
		}
	}
}

func TestRelay(t *testing.T) {
	src, writer := net.Pipe()
	dst, reader := net.Pipe()
	defer src.Close()
	defer dst.Close()
	defer reader.Close()
	deadline := time.Now().Add(3 * time.Second)
	for _, c := range []net.Conn{src, writer, dst, reader} {
		_ = c.SetDeadline(deadline)
	}
	want := bytes.Repeat([]byte("stream-test"), 18000)
	done := make(chan error, 1)
	go copyStream(dst, src, fromTLS, &relayActivity{}, done)
	go func() {
		_, _ = writer.Write(want)
		_ = writer.Close()
	}()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, want) {
		t.Fatal("relay data mismatch")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not finish")
	}
}

// finalReader models a final TLS record accompanied by EOF. An optional
// first read limit can split a discriminator or the two-byte length field.
type finalReader struct {
	data  []byte
	split int
}

func (r *finalReader) Read(p []byte) (int, error) {
	if r.split > 0 && r.split < len(p) {
		p = p[:r.split]
		r.split = 0
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		return n, io.EOF
	}
	return n, nil
}

type testBackend struct {
	net.Conn
	path     string
	deadline time.Time
	writes   int
	data     []byte
	fail     string
	closed   bool
}

func (c *testBackend) dial(network, path string, timeout time.Duration) (net.Conn, error) {
	if network != "tcp4" || timeout <= 0 {
		return nil, net.ErrClosed
	}
	c.path = path
	return c, nil
}

func (c *testBackend) SetWriteDeadline(d time.Time) error {
	if (d.IsZero() && c.fail == "clear") || (!d.IsZero() && c.fail == "set") {
		return net.ErrClosed
	}
	c.deadline = d
	return nil
}

func (c *testBackend) Write(p []byte) (int, error) {
	c.writes++
	if !c.deadline.After(time.Now()) || c.fail == "write" {
		return 0, net.ErrClosed
	}
	if c.fail == "short" {
		return len(p) - 1, nil
	}
	c.data = append(c.data, p...)
	return len(p), nil
}

func (c *testBackend) Close() error {
	c.closed = true
	return nil
}

func TestRouteFrames(t *testing.T) {
	var key [32]byte
	copy(key[:], "test\r\n\r\nkey")
	state := &context{entries: [][32]byte{key}}
	for _, size := range []int{0, 1, 16349, 16350, 16351, 32768, 65535} {
		frame := binary.BigEndian.AppendUint16(key[:], uint16(size))
		frame = append(frame, bytes.Repeat([]byte{0x5a}, size)...)
		for _, split := range []int{0, 8, 31, 32, 33, 34} {
			src := &finalReader{data: frame, split: split}
			dst := new(testBackend)
			if routeWithDial(src, state, "h2", dst.dial) != dst ||
				dst.path != "127.0.0.1:16080" || dst.writes != 1 ||
				!bytes.Equal(dst.data, frame) || !dst.deadline.IsZero() || dst.closed {
				t.Fatalf("bad first write for padding=%d split=%d", size, split)
			}
		}
		for _, end := range []int{8, 31, 32, 33, len(frame) - 1} {
			dst := new(testBackend)
			if routeWithDial(&finalReader{data: frame[:end]}, state, "", dst.dial) != nil || dst.path != "" {
				t.Fatalf("routed truncated frame padding=%d end=%d", size, end)
			}
		}
	}
	// Data following the first frame in the same read must not be dropped.
	data := append(binary.BigEndian.AppendUint16(key[:], 0), []byte("payload")...)
	dst := new(testBackend)
	if routeWithDial(&finalReader{data: data}, state, "", dst.dial) != dst || !bytes.Equal(dst.data, data) {
		t.Fatal("lost data after first frame")
	}
}

func TestRouteHTTP(t *testing.T) {
	for _, tc := range []struct {
		alpn, path, request string
	}{
		{"http/1.1", "127.0.0.1:16081", "GET / HTTP/1.0\r\n\r\n"},
		{"h2", "127.0.0.1:16082", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{"", "127.0.0.1:16081", "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"},
	} {
		src := &finalReader{data: []byte(tc.request), split: 3}
		dst := new(testBackend)
		if routeWithDial(src, &context{}, tc.alpn, dst.dial) != dst || dst.path != tc.path ||
			string(dst.data) != tc.request || !dst.deadline.IsZero() {
			t.Fatalf("bad HTTP route for %q", tc.alpn)
		}
	}
}

func TestRouteWriteFailure(t *testing.T) {
	for _, failure := range []string{"set", "write", "short", "clear"} {
		dst := &testBackend{fail: failure}
		src := bytes.NewReader([]byte("GET / HTTP/1.0\r\n\r\n"))
		if routeWithDial(src, &context{}, "", dst.dial) != nil || !dst.closed {
			t.Fatalf("backend left open after %s failure", failure)
		}
	}
}

func TestHalfCloseIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var activity relayActivity
		done := make(chan error, 2)
		exited := make(chan error, 1)
		src, writer := net.Pipe()
		defer src.Close()
		defer writer.Close()
		go func() {
			done <- activity.transfer(io.Discard, src, make([]byte, 32))
		}()
		go func() {
			exited <- activity.wait(done, 12*time.Second)
		}()
		time.Sleep(time.Minute)
		if activity.watching.Load() {
			t.Fatal("idle timer started before half-close")
		}
		done <- nil
		synctest.Wait()
		for i := 0; i < 5; i++ {
			time.Sleep(11 * time.Second)
			select {
			case <-exited:
				t.Fatal("active transfer interrupted")
			default:
			}
			if _, err := writer.Write([]byte("more")); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		last := time.Now()
		if err := <-exited; err != errRelayIdle {
			t.Fatalf("expected idle timeout, got %v", err)
		}
		if elapsed := time.Since(last); elapsed != 12*time.Second {
			t.Fatalf("idle duration %s", elapsed)
		}
	})
}

func TestTransferFinalRead(t *testing.T) {
	var activity relayActivity
	buf := make([]byte, 32)
	for _, tc := range []struct {
		fail string
		want error
	}{
		{"", nil},
		{"short", io.ErrShortWrite},
		{"write", net.ErrClosed},
	} {
		src := &finalReader{data: []byte("final bytes")}
		dst := &testBackend{deadline: time.Now().Add(time.Minute), fail: tc.fail}
		if err := activity.transfer(dst, src, buf); err != tc.want {
			t.Fatalf("%q: got %v, want %v", tc.fail, err, tc.want)
		}
		if tc.want == nil && string(dst.data) != "final bytes" {
			t.Fatal("lost final read")
		}
	}
}

func TestRelayCompletion(t *testing.T) {
	for _, tc := range []struct{ first, second, want error }{
		{net.ErrClosed, nil, net.ErrClosed},
		{nil, io.ErrShortWrite, io.ErrShortWrite},
		{nil, nil, nil},
	} {
		var activity relayActivity
		done := make(chan error, 2)
		done <- tc.first
		done <- tc.second
		if err := activity.wait(done, 12*time.Second); err != tc.want || activity.watching.Load() {
			t.Fatalf("unexpected completion for %v: %v", tc, err)
		}
	}
}

func TestTransferAllocations(t *testing.T) {
	var activity relayActivity
	buf := make([]byte, 16<<10)
	data := make([]byte, 2*len(buf)+1)
	src := bytes.NewReader(data)
	allocs := testing.AllocsPerRun(100, func() {
		src.Reset(data)
		if err := activity.transfer(io.Discard, src, buf); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("ordinary transfer loop allocated %v times", allocs)
	}
}

func TestBufferClearing(t *testing.T) {
	for _, size := range []int{16 << 10, 32 << 10} {
		// No other goroutine can reuse this private pool during inspection.
		pool := newBufferPool(size)
		buf := pool.Get().(*[]byte)
		for i := range *buf {
			(*buf)[i] = 0x5a
		}
		releaseBuffer(pool, buf)
		if !bytes.Equal(*buf, make([]byte, size)) {
			t.Fatalf("uncleared buffer of size %d", size)
		}
	}
}

// Model decrypted TLS reads of at most one 16 KiB record, or unrestricted
// reads from the backend. No sockets, TLS work or scheduling in these timings.
type benchConn struct {
	net.Conn
	src   bytes.Reader
	limit int
}

func (c *benchConn) Read(p []byte) (int, error) {
	if c.limit != 0 && len(p) > c.limit {
		p = p[:c.limit]
	}
	return c.src.Read(p)
}

func (c *benchConn) Write(p []byte) (int, error) { return len(p), nil }

// Preserve the former copy loop locally for same-process A/B measurements.
func baselineCopy(dst, src net.Conn, done chan<- error) {
	buf := toTLS.Get().(*[]byte)
	_, err := io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *buf)
	releaseBuffer(toTLS, buf)
	if err == nil {
		if s, ok := dst.(interface{ CloseWrite() error }); ok {
			err = s.CloseWrite()
		}
	}
	done <- err
}

func BenchmarkRelay(b *testing.B) {
	for _, direction := range []string{"fromTLS", "toTLS"} {
		for _, size := range []int{256, 1 << 20} {
			for _, version := range []string{"baseline", "current"} {
				b.Run(fmt.Sprintf("%s/%d/%s", direction, size, version), func(b *testing.B) {
					src, dst := new(benchConn), new(benchConn)
					pool := toTLS
					if direction == "fromTLS" {
						src.limit = 16 << 10
						pool = fromTLS
					}
					payload := bytes.Repeat([]byte{1}, size)
					done := make(chan error, 1)
					var activity relayActivity
					b.ReportAllocs()
					b.SetBytes(int64(size))
					for b.Loop() {
						src.src.Reset(payload)
						if version == "baseline" {
							baselineCopy(dst, src, done)
						} else {
							copyStream(dst, src, pool, &activity, done)
						}
						if err := <-done; err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}
