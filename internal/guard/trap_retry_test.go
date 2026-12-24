package guard

import (
	"errors"
	"net"
	"testing"
	"time"

	"andey-proxy/internal/config"
)

type flakyListener struct {
	net.Listener
	failures int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func TestTrapSurvivesTemporaryAcceptErrors(t *testing.T) {
	cfg, err := config.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.State().Close()
	m := NewEngine(cfg).Trap
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := inner.Addr().String()
	ln := &flakyListener{Listener: inner, failures: 2}
	m.mu.Lock()
	m.listeners[addr] = ln
	m.mu.Unlock()
	m.wg.Add(1)
	go m.accept(addr, ln)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if s := m.Status(); s.Exempted == 1 && s.Error == "" { // 回环地址按豁免计数
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("trap did not recover: %+v", m.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.Stop() // 主动停止时须立即退出
}
