// Package main terminates TLS on a local Unix socket for a rate-limited HAProxy
// frontend. Routing is restricted to three fixed loopback services.
package main

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	tlsDir                       = flag.String("tls", "/etc/edge-proxy-tls", "TLS material directory")
	listener                     = flag.String("listen", "/run/edge-tls/in.sock", "TLS ingress Unix socket")
	check                        = flag.Bool("check", false, "validate TLS files and exit")
	current                      atomic.Pointer[context]
	accepted, negotiated, failed atomic.Uint64
	busy, handshakeEOF           atomic.Uint64
	routeFailed, relayFailed     atomic.Uint64
	relayIdle, closeFailed       atomic.Uint64
	closeTLS, closeBackend       atomic.Uint64
	errRelayIdle                 = errors.New("relay idle")
	errRelayClose                = errors.New("relay shutdown failed")
	invalid                      = errors.New("invalid ECH key file")
	fromTLS                      = newBufferPool(16 << 10)
	toTLS                        = newBufferPool(32 << 10)
)

type context struct {
	config  *tls.Config
	entries [][32]byte
}

// sing-box stores a pair of length-prefixed fields per ECH key. The standard
// crypto/tls implementation handles the handshake, key agreement and AEAD.
func decodeKey(b []byte) (tls.EncryptedClientHelloKey, error) {
	var out tls.EncryptedClientHelloKey
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "ECH KEYS" || len(bytes.TrimSpace(rest)) != 0 {
		return out, invalid
	}
	at := block.Bytes
	read := func() []byte {
		if len(at) < 2 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(at[:2]))
		if n == 0 || len(at) < 2+n {
			return nil
		}
		field := at[2 : 2+n]
		at = at[2+n:]
		return field
	}
	out.PrivateKey = read()
	out.Config = read()
	if len(out.PrivateKey) != 32 || len(out.Config) < 8 || len(at) != 0 || int(binary.BigEndian.Uint16(out.Config[2:4])) != len(out.Config)-4 {
		return out, invalid
	}
	out.SendAsRetry = true
	return out, nil
}

func load(dir string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
	if err != nil {
		return nil, errors.New("certificate and key do not match")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "ech.pem"))
	if err != nil {
		return nil, errors.New("ECH key unavailable")
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "hostname"))
	if err != nil {
		return nil, errors.New("hostname unavailable")
	}
	name := strings.TrimSpace(string(b))
	if cert.Leaf == nil || len(name) < 3 || cert.Leaf.VerifyHostname(name) != nil || time.Now().After(cert.Leaf.NotAfter) || time.Now().Before(cert.Leaf.NotBefore) {
		return nil, errors.New("certificate hostname or dates invalid")
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(hello.ServerName, name) {
				return nil, errors.New("unknown host")
			}
			return &cert, nil
		},
	}
	return cfg, nil
}

func reload() error {
	cfg, err := load(*tlsDir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(*tlsDir, "dispatch"))
	if err != nil {
		return errors.New("routing table unavailable")
	}
	state := &context{config: cfg}
	for _, item := range strings.Fields(string(raw)) {
		key, err := hex.DecodeString(item)
		if err != nil || len(key) != 32 {
			return errors.New("invalid routing table")
		}
		state.entries = append(state.entries, [32]byte(key))
	}
	if len(state.entries) < 1 || len(state.entries) > 65 {
		return errors.New("invalid entry count")
	}
	current.Store(state)
	return nil
}

func newBufferPool(size int) *sync.Pool {
	return &sync.Pool{New: func() any { b := make([]byte, size); return &b }}
}

func releaseBuffer(pool *sync.Pool, buf *[]byte) {
	clear(*buf)
	pool.Put(buf)
}

// HAProxy normally closes idle connections at 15 minutes. Both pumps may
// instead be blocked on the loopback backend, unable to see a frontend
// disconnect. Check for a fully stalled relay once a minute as a backstop.
const relayStallTimeout = 16 * time.Minute

type relayActivity struct {
	progress atomic.Bool
	start    time.Time
	watching atomic.Bool
	last     atomic.Int64
}

// Use the supplied buffer directly. io.CopyBuffer may bypass it via ReaderFrom
// or WriterTo, and masking those methods with wrappers allocates per stream.
func (a *relayActivity) transfer(dst io.Writer, src io.Reader, buf []byte) error {
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			written, err := dst.Write(buf[:n])
			if err != nil {
				return err
			}
			if written != n {
				return io.ErrShortWrite
			}
			if a.watching.Load() {
				a.last.Store(int64(time.Since(a.start)))
			} else if !a.progress.Load() {
				// Avoid a clock read or an atomic write on every chunk.
				a.progress.Store(true)
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil
			}
			return readErr
		}
	}
}

func (a *relayActivity) wait(done <-chan error, idle time.Duration) error {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for quiet := time.Duration(0); ; {
		select {
		case err := <-done:
			if err != nil && err != errRelayClose {
				return err
			}
			// CloseWrite can fail after EOF with reverse data still in flight.
			// Prefer a transfer error or timeout over a shutdown error.
			if tail := a.waitTail(done, idle, timer); tail != nil {
				return tail
			}
			return err
		case <-timer.C:
			if a.progress.Swap(false) {
				quiet = 0
			} else {
				quiet += time.Minute
				if quiet >= relayStallTimeout {
					return errRelayIdle
				}
			}
			timer.Reset(time.Minute)
		}
	}
}

func (a *relayActivity) waitTail(done <-chan error, idle time.Duration, timer *time.Timer) error {
	select {
	case err := <-done:
		return err
	default:
	}
	// Publishing watching publishes start to the remaining writer.
	a.start = time.Now()
	a.watching.Store(true)
	timer.Reset(idle)
	for {
		select {
		case err := <-done:
			return err
		case <-timer.C:
			remaining := idle - (time.Since(a.start) - time.Duration(a.last.Load()))
			if remaining <= 0 {
				select {
				case err := <-done:
					return err
				default:
					return errRelayIdle
				}
			}
			timer.Reset(remaining)
		}
	}
}

func copyStream(dst net.Conn, src net.Conn, pool *sync.Pool, activity *relayActivity, done chan<- error) {
	buf := pool.Get().(*[]byte)
	err := activity.transfer(dst, src, *buf)
	releaseBuffer(pool, buf)
	if err == nil {
		if s, ok := dst.(interface{ CloseWrite() error }); ok {
			if s.CloseWrite() != nil {
				if _, tlsSide := dst.(*tls.Conn); tlsSide {
					closeTLS.Add(1)
				} else {
					closeBackend.Add(1)
				}
				err = errRelayClose
			}
		}
	}
	done <- err
}

func route(secure *tls.Conn, state *context, st tls.ConnectionState) net.Conn {
	return routeWithDial(secure, state, st.NegotiatedProtocol, net.DialTimeout)
}

func routeWithDial(secure io.Reader, state *context, alpn string, dial func(string, string, time.Duration) (net.Conn, error)) net.Conn {
	// The protocol backend still checks each username and password. Use the
	// same 32-byte discriminator as the original HAProxy map. Short requests
	// may be split across TLS records, never assume a single complete Read.
	// Keep the complete first frame in one write. Some clients divide the
	// initial TLS data across multiple records. A digest-only write would
	// leave the backend without a padding length.
	head := fromTLS.Get().(*[]byte)
	prefix := *head
	defer releaseBuffer(fromTLS, head)
	n := 0
	var eof bool
	for n < 32 {
		m, err := secure.Read(prefix[n:])
		if m == 0 || (err != nil && err != io.EOF) {
			return nil
		}
		eof = err == io.EOF
		n += m
		if n < 32 && bytes.Contains(prefix[:n], []byte("\r\n\r\n")) {
			possible := false
			for _, v := range state.entries {
				if bytes.Equal(v[:n], prefix[:n]) {
					possible = true
					break
				}
			}
			if !possible {
				break
			}
		}
		if eof && n < 32 {
			return nil
		}
	}
	path := "127.0.0.1:16081"
	if alpn == "h2" {
		path = "127.0.0.1:16082"
	}
	match := 0
	if n >= 32 {
		for _, v := range state.entries {
			match |= subtle.ConstantTimeCompare(v[:], prefix[:32])
		}
		if match == 1 {
			if n < 34 {
				if eof {
					return nil
				}
				if _, err := io.ReadFull(secure, prefix[n:34]); err != nil {
					return nil
				}
				n = 34
			}
			first := 34 + int(binary.BigEndian.Uint16(prefix[32:34]))
			if eof && n < first {
				return nil
			}
			if first > len(prefix) {
				next := make([]byte, first)
				copy(next, prefix[:n])
				prefix = next
				defer clear(next)
			}
			if n < first {
				if _, err := io.ReadFull(secure, prefix[n:first]); err != nil {
					return nil
				}
				n = first
			}
			path = "127.0.0.1:16080"
		}
	}
	dst, err := dial("tcp4", path, 2*time.Second)
	if err != nil {
		return nil
	}
	if err = dst.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		dst.Close()
		return nil
	}
	written, err := dst.Write(prefix[:n])
	if err != nil || written != n || dst.SetWriteDeadline(time.Time{}) != nil {
		dst.Close()
		return nil
	}
	return dst
}

func serve(raw net.Conn) {
	defer raw.Close()
	if raw.SetDeadline(time.Now().Add(8*time.Second)) != nil {
		failed.Add(1)
		return
	}
	state := current.Load()
	secure := tls.Server(raw, state.config)
	if err := secure.Handshake(); err != nil {
		if err == io.EOF {
			handshakeEOF.Add(1)
		} else {
			failed.Add(1)
		}
		return
	}
	st := secure.ConnectionState()
	if st.ECHAccepted {
		negotiated.Add(1)
	}
	accepted.Add(1)
	dst := route(secure, state, st)
	if dst == nil {
		routeFailed.Add(1)
		return
	}
	defer dst.Close()
	if raw.SetDeadline(time.Time{}) != nil {
		relayFailed.Add(1)
		return
	}
	end := make(chan error, 2)
	var activity relayActivity
	var pumps sync.WaitGroup
	pumps.Go(func() { copyStream(dst, secure, fromTLS, &activity, end) })
	pumps.Go(func() { copyStream(secure, dst, toTLS, &activity, end) })
	err := activity.wait(end, 12*time.Second)
	if err != nil {
		// Unblock both directions before releasing the connection slot.
		raw.Close()
		dst.Close()
	}
	pumps.Wait()
	if err == errRelayIdle {
		relayIdle.Add(1)
	} else if err == errRelayClose {
		closeFailed.Add(1)
	} else if err != nil {
		relayFailed.Add(1)
	}
}

func main() {
	flag.Parse()
	log.SetFlags(0)
	if err := reload(); err != nil {
		log.Fatal(err)
	}
	if *check {
		fmt.Println("TLS certificate and ECH key OK")
		return
	}
	limit := make(chan struct{}, 1024)
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1)
	go func() {
		for s := range sig {
			if s == syscall.SIGUSR1 {
				log.Printf("TLS totals accepted=%d ech=%d failed=%d active=%d busy=%d handshake_eof=%d route_failed=%d relay_failed=%d relay_idle=%d close_failed=%d close_tls=%d close_backend=%d",
					accepted.Load(), negotiated.Load(), failed.Load(), len(limit), busy.Load(), handshakeEOF.Load(),
					routeFailed.Load(), relayFailed.Load(), relayIdle.Load(), closeFailed.Load(), closeTLS.Load(), closeBackend.Load())
			} else if err := reload(); err != nil {
				log.Print("reload rejected, previous TLS context retained")
			} else {
				log.Print("TLS context reloaded")
			}
		}
	}()
	if info, err := os.Lstat(*listener); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			log.Fatal("unexpected listener path")
		}
		if c, e := net.DialTimeout("unix", *listener, time.Second); e == nil {
			c.Close()
			log.Fatal("listener in use")
		}
		if err = os.Remove(*listener); err != nil {
			log.Fatal("cannot replace old socket")
		}
	}
	sock, err := net.ListenUnix("unix", &net.UnixAddr{Name: *listener, Net: "unix"})
	if err != nil {
		log.Fatal("Unix listener unavailable")
	}
	defer sock.Close()
	if err = os.Chmod(*listener, 0660); err != nil {
		log.Fatal("socket permission failure")
	}
	for {
		conn, err := sock.AcceptUnix()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case limit <- struct{}{}:
			go func() { defer func() { <-limit }(); serve(conn) }()
		default:
			busy.Add(1)
			conn.Close()
		}
	}
}
