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
	invalid                      = errors.New("invalid ECH key file")
	pool                         = sync.Pool{New: func() any { b := make([]byte, 32768); return &b }}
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

// The HAProxy frontend owns connection limits and inactivity timeouts. Preserve
// half-closes for requests that finish writing before their response arrives.
func copyStream(dst net.Conn, src net.Conn, done chan<- error) {
	buf := pool.Get().(*[]byte)
	_, err := io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *buf)
	clear(*buf)
	pool.Put(buf)
	if err == nil {
		if s, ok := dst.(interface{ CloseWrite() error }); ok {
			err = s.CloseWrite()
		}
	}
	done <- err
}

func route(secure *tls.Conn, state *context, st tls.ConnectionState) net.Conn {
	// The protocol backend still checks each username and password. Use the
	// same 32-byte discriminator as the original HAProxy map. Short requests
	// may be split across TLS records, never assume a single complete Read.
	// Keep the complete first frame in one write. Some clients divide the
	// initial TLS data across multiple records. A digest-only write would
	// leave the backend without a padding length.
	head := pool.Get().(*[]byte)
	prefix := *head
	defer func() { clear(*head); pool.Put(head) }()
	n := 0
	for n < 32 {
		m, err := secure.Read(prefix[n:])
		if err != nil || m == 0 {
			return nil
		}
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
	}
	path := "127.0.0.1:16081"
	if st.NegotiatedProtocol == "h2" {
		path = "127.0.0.1:16082"
	}
	match := 0
	if n >= 32 {
		for _, v := range state.entries {
			match |= subtle.ConstantTimeCompare(v[:], prefix[:32])
		}
		if match == 1 {
			if n < 34 {
				if _, err := io.ReadFull(secure, prefix[n:34]); err != nil {
					return nil
				}
				n = 34
			}
			first := 34 + int(binary.BigEndian.Uint16(prefix[32:34]))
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
	dst, err := net.DialTimeout("tcp4", path, 2*time.Second)
	if err != nil {
		return nil
	}
	if _, err = dst.Write(prefix[:n]); err != nil {
		dst.Close()
		return nil
	}
	return dst
}

func serve(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	state := current.Load()
	secure := tls.Server(raw, state.config)
	if err := secure.Handshake(); err != nil {
		if err != io.EOF {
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
		return
	}
	defer dst.Close()
	_ = raw.SetDeadline(time.Time{})
	end := make(chan error, 2)
	go copyStream(dst, secure, end)
	go copyStream(secure, dst, end)
	if err := <-end; err != nil {
		return
	}
	limit := time.Now().Add(12 * time.Second)
	_ = raw.SetDeadline(limit)
	_ = dst.SetDeadline(limit)
	<-end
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
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1)
	go func() {
		for s := range sig {
			if s == syscall.SIGUSR1 {
				log.Printf("TLS totals accepted=%d ech=%d failed=%d", accepted.Load(), negotiated.Load(), failed.Load())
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
	limit := make(chan struct{}, 1024)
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
			conn.Close()
		}
	}
}
