package main

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestRelayBlockedOnBackend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a relayActivity
		front, client := net.Pipe()
		back, backend := net.Pipe()
		defer front.Close()
		defer client.Close()
		defer back.Close()
		defer backend.Close()
		done := make(chan error, 2)
		go func() { done <- a.transfer(back, front, make([]byte, 32)) }()
		go func() { done <- a.transfer(front, back, make([]byte, 32)) }()
		if _, err := client.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
		// No backend reader or writer. Disconnecting the frontend cannot
		// interrupt either operation already blocked on the backend.
		client.Close()
		synctest.Wait()
		start := time.Now()
		if err := a.wait(done, 12*time.Second); err != errRelayIdle {
			t.Fatalf("stalled relay returned %v", err)
		}
		if elapsed := time.Since(start); elapsed != relayStallTimeout {
			t.Fatalf("stall detected after %s", elapsed)
		}
		back.Close()
		front.Close()
		for range 2 {
			if err := <-done; err == nil {
				t.Fatal("expected interrupted backend operation")
			}
		}
	})
}

func TestRelayProgressBeforeHalfClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var a relayActivity
		done := make(chan error, 2)
		exited := make(chan error, 1)
		go func() { exited <- a.wait(done, 12*time.Second) }()
		synctest.Wait()
		for range 4 {
			time.Sleep(14*time.Minute + 30*time.Second)
			select {
			case err := <-exited:
				t.Fatalf("active relay ended early: %v", err)
			default:
			}
			if err := a.transfer(io.Discard, bytes.NewReader([]byte("ok")), make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
		}
		done <- nil
		start := time.Now()
		if err := <-exited; err != errRelayIdle || time.Since(start) != 12*time.Second {
			t.Fatalf("half-close ended after %s with %v", time.Since(start), err)
		}
	})
}
