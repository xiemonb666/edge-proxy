package main

import (
	"bytes"
	"io"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

type failedCloseConn struct{ net.Conn }

func (failedCloseConn) CloseWrite() error { return syscall.EPIPE }

type readEOFConn struct{ net.Conn }

func (readEOFConn) Read([]byte) (int, error) { return 0, io.EOF }

func TestCloseWriteFailureDrainsReverseData(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, client := net.Pipe()
		dst, backend := net.Pipe()
		defer raw.Close()
		defer client.Close()
		defer dst.Close()
		defer backend.Close()
		front, back := failedCloseConn{raw}, readEOFConn{dst}
		var a relayActivity
		done := make(chan error, 2)
		exit := make(chan error, 1)
		pool := newBufferPool(32)

		// The relay has read the last request but the backend has yet to
		// accept it. The backend's response side is already at EOF.
		go copyStream(back, front, pool, &a, done)
		want := []byte("last request bytes")
		if _, err := client.Write(want); err != nil {
			t.Fatal(err)
		}
		client.Close()
		synctest.Wait()
		copyStream(front, back, pool, &a, done)
		go func() {
			err := a.wait(done, 12*time.Second)
			if err != nil {
				// Mirror serve's cancellation on a terminal relay result.
				raw.Close()
				dst.Close()
			}
			exit <- err
		}()
		synctest.Wait()

		got := make([]byte, len(want))
		if _, err := io.ReadFull(backend, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("lost reverse data: got %q, err %v", got, err)
		}
		if err := <-exit; err != errRelayClose {
			t.Fatalf("lost shutdown error: %v", err)
		}
	})
}

func TestCloseWriteFailurePrecedence(t *testing.T) {
	for _, tc := range []struct{ first, second, want error }{
		{errRelayClose, nil, errRelayClose},
		{errRelayClose, errRelayClose, errRelayClose},
		{errRelayClose, syscall.EPIPE, syscall.EPIPE},
		{syscall.EPIPE, errRelayClose, syscall.EPIPE},
	} {
		var a relayActivity
		done := make(chan error, 2)
		done <- tc.first
		done <- tc.second
		if err := a.wait(done, 12*time.Second); err != tc.want {
			t.Fatalf("completion %v: got %v", tc, err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		var a relayActivity
		done := make(chan error, 1)
		done <- errRelayClose
		start := time.Now()
		if err := a.wait(done, 12*time.Second); err != errRelayIdle || time.Since(start) != 12*time.Second {
			t.Fatalf("stalled tail ended after %s with %v", time.Since(start), err)
		}
	})
}
