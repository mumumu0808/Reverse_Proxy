package forward

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestUDPResolverNeverBlocksPacketLoop(t *testing.T) {
	release := make(chan error)
	r := &udpResolver{ctx: context.Background(), entries: map[string]*udpResolved{}}
	want := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	r.resolve = func(string) (*net.UDPAddr, error) {
		if err := <-release; err != nil {
			return nil, err
		}
		return want, nil
	}
	start := time.Now()
	for range 100 {
		if _, err := r.lookup("dns.example:53"); err == nil {
			t.Fatal("unresolved target returned an address")
		}
	}
	if a, err := r.lookup("[2001:db8::1]:53"); err != nil || a.Port != 53 {
		t.Fatal("literal address was not immediate:", a, err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("lookup blocked on DNS")
	}
	settle := func() {
		t.Helper()
		for range 500 {
			r.mu.Lock()
			pending := r.entries["dns.example:53"].pending
			r.mu.Unlock()
			if !pending {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("refresh did not finish")
	}
	expire := func() { r.mu.Lock(); r.entries["dns.example:53"].next = time.Time{}; r.mu.Unlock() }
	release <- nil
	settle()
	if a, err := r.lookup("dns.example:53"); err != nil || a != want {
		t.Fatal("resolved address not used:", a, err)
	}
	expire()
	r.lookup("dns.example:53")
	release <- errors.New("dns down")
	settle()
	if a, err := r.lookup("dns.example:53"); err != nil || a != want {
		t.Fatal("failed refresh discarded the working address:", a, err)
	}
}

func TestUDPResolverResolvesHostname(t *testing.T) {
	r := newUDPResolver(t.Context(), nil)
	a, err := r.resolveHost("localhost:5353")
	if err != nil || !a.IP.IsLoopback() || a.Port != 5353 {
		t.Fatal(a, err)
	}
}
