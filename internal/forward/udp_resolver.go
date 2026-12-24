package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	udpResolveTTL     = 30 * time.Second // 成功结果的刷新间隔
	udpResolveRetry   = 3 * time.Second  // 失败后的重试间隔
	udpResolveTimeout = 10 * time.Second
)

var errUDPResolving = errors.New("目标域名正在解析")

// udpResolver 在后台解析 UDP 目标域名。收包循环由所有会话共享，
// 同步等待 DNS 会在解析缓慢或故障时拖停整条规则的转发。
type udpResolver struct {
	ctx     context.Context
	resolve func(string) (*net.UDPAddr, error)
	mu      sync.Mutex
	entries map[string]*udpResolved
}

type udpResolved struct {
	addr    *net.UDPAddr
	err     error
	next    time.Time
	pending bool
}

func newUDPResolver(ctx context.Context, targets []string) *udpResolver {
	r := &udpResolver{ctx: ctx, entries: make(map[string]*udpResolved)}
	r.resolve = r.resolveHost
	for _, target := range targets {
		_, _ = r.lookup(target) // 预热，通常在首个数据包到达前完成
	}
	return r
}

func (r *udpResolver) resolveHost(target string) (*net.UDPAddr, error) {
	host, service, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.ctx, udpResolveTimeout)
	defer cancel()
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", service)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	// 与 net.ResolveUDPAddr 一致，优先 IPv4。
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			return &net.UDPAddr{IP: ip.IP, Port: port}, nil
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("目标域名没有可用地址")
	}
	return &net.UDPAddr{IP: ips[0].IP, Port: port, Zone: ips[0].Zone}, nil
}

// lookup 立即返回已知地址；IP 目标直接解析。域名过期时后台刷新并继续使用旧地址，
// 尚无地址时返回错误，由客户端重发（UDP 本就允许丢包）。
func (r *udpResolver) lookup(target string) (*net.UDPAddr, error) {
	if ap, err := netip.ParseAddrPort(target); err == nil {
		return net.UDPAddrFromAddrPort(ap), nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.entries[target]
	if e == nil {
		e = &udpResolved{err: errUDPResolving}
		r.entries[target] = e
	}
	if !e.pending && !time.Now().Before(e.next) {
		e.pending = true
		go r.refresh(target, e)
	}
	if e.addr != nil {
		return e.addr, nil
	}
	return nil, e.err
}

func (r *udpResolver) refresh(target string, e *udpResolved) {
	addr, err := r.resolve(target)
	r.mu.Lock()
	defer r.mu.Unlock()
	e.pending = false
	e.err = err
	if err != nil {
		e.next = time.Now().Add(udpResolveRetry)
		return
	}
	e.addr, e.next = addr, time.Now().Add(udpResolveTTL)
}
