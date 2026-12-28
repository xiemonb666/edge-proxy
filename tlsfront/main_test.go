package main

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"testing"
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
	go copyStream(dst, src, done)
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
