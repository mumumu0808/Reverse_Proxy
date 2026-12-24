package webproxy

import (
	"bufio"
	"bytes"
	"container/list"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"andey-proxy/internal/netutil"
)

// connGate 限制全部公开站点合计的连接数，避免大量空闲或慢速连接耗尽
// 小内存设备的内存与文件描述符。达到总上限时先回收最久未用的空闲
// keep-alive 连接；没有可回收的连接才拒绝新连接。
type connGate struct {
	max, maxPerClient int
	clientKey         func(net.Addr) string // 返回空串表示不计入单一来源上限

	mu        sync.Mutex
	open      int
	perClient map[string]int
	idle      *list.List // 元素为 *gatedConn，最久空闲的在前
	lastLog   time.Time
}

func newConnGate(limit int) *connGate {
	return &connGate{max: limit, maxPerClient: limit / 2, clientKey: gateClient, perClient: make(map[string]int), idle: list.New()}
}

// siteConns 由进程内全部站点监听器共用。
var siteConns = newConnGate(defaultConnLimit(memoryTotalBytes(), openFileLimit()))

// defaultConnLimit 按设备内存与文件描述符上限推算连接数上限。每条 TLS 连接约占
// 几十 KiB，反向代理的每条连接还可能对应一条后端连接，因此至多使用约一半描述符。
func defaultConnLimit(memory, files uint64) int {
	limit := 8192
	switch {
	case memory == 0: // 无法读取内存大小（非 Linux 开发环境）
		limit = 2048
	case memory <= 160<<20:
		limit = 256
	case memory <= 320<<20:
		limit = 512
	case memory <= 640<<20:
		limit = 1024
	case memory <= 2200<<20:
		limit = 2048
	}
	if files > 0 && files < 1<<20 {
		if byFiles := (int(files) - 128) / 2; byFiles < limit {
			limit = byFiles
		}
	}
	return max(limit, 64)
}

func memoryTotalBytes() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseMemTotal(data)
}

func parseMemTotal(data []byte) uint64 {
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		fields := bytes.Fields(lines.Bytes())
		if len(fields) >= 2 && string(fields[0]) == "MemTotal:" {
			kib, err := strconv.ParseUint(string(fields[1]), 10, 64)
			if err != nil {
				return 0
			}
			return kib << 10
		}
	}
	return 0
}

// admit 为新连接占用一个名额；返回 nil 表示应立即关闭该连接。
func (g *connGate) admit(conn net.Conn) net.Conn {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return conn
	}
	client := g.clientKey(conn.RemoteAddr())
	g.mu.Lock()
	var victim *gatedConn
	reason := ""
	if client != "" && g.perClient[client] >= g.maxPerClient {
		reason = "单一来源达到上限 " + strconv.Itoa(g.maxPerClient)
	} else if g.open >= g.max {
		if front := g.idle.Front(); front != nil {
			victim = front.Value.(*gatedConn)
			g.releaseLocked(victim)
		} else {
			reason = "全部站点合计达到上限 " + strconv.Itoa(g.max)
		}
	}
	if reason != "" {
		report := time.Since(g.lastLog) >= time.Minute
		if report {
			g.lastLog = time.Now()
		}
		g.mu.Unlock()
		if report {
			log.Printf("[webproxy] 警告：站点连接数过多，已拒绝新连接（%s），来源: %s", reason, conn.RemoteAddr())
		}
		return nil
	}
	gated := &gatedConn{TCPConn: tcp, gate: g, client: client}
	g.open++
	if client != "" {
		g.perClient[client]++
	}
	g.mu.Unlock()
	if victim != nil {
		_ = victim.TCPConn.Close()
	}
	return gated
}

// gateClient 返回按来源计数的键；回环地址不计入单一来源上限，
// 因为本机的隧道或前置代理会把所有访客汇聚到同一地址。
func gateClient(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
		return ""
	}
	return netutil.ClientKey(host)
}

func (g *connGate) releaseLocked(c *gatedConn) {
	if c.released {
		return
	}
	c.released = true
	g.setIdleLocked(c, false)
	g.open--
	if c.client != "" {
		if g.perClient[c.client]--; g.perClient[c.client] <= 0 {
			delete(g.perClient, c.client)
		}
	}
}

func (g *connGate) setIdleLocked(c *gatedConn, idle bool) {
	if c.idle != nil {
		g.idle.Remove(c.idle)
		c.idle = nil
	}
	if idle && !c.released {
		c.idle = g.idle.PushBack(c)
	}
}

// connState 供 http.Server.ConnState 使用，跟踪哪些连接处于空闲可回收状态。
func (g *connGate) connState(conn net.Conn, state http.ConnState) {
	c := gatedOf(conn)
	if c == nil {
		return
	}
	g.mu.Lock()
	g.setIdleLocked(c, state == http.StateIdle)
	g.mu.Unlock()
}

// gatedOf 从 TLS 与协议嗅探包装中取出计数连接。
func gatedOf(conn net.Conn) *gatedConn {
	for {
		switch c := conn.(type) {
		case *gatedConn:
			return c
		case *tls.Conn:
			conn = c.NetConn()
		case *sniffConn:
			conn = c.Conn
		default:
			return nil
		}
	}
}

// gatedConn 关闭时归还名额。内嵌 *net.TCPConn 以保留 sendfile 与半关闭能力。
type gatedConn struct {
	*net.TCPConn
	gate   *connGate
	client string

	// 以下字段由 gate.mu 保护
	idle     *list.Element
	released bool
}

func (c *gatedConn) Close() error {
	c.gate.mu.Lock()
	c.gate.releaseLocked(c)
	c.gate.mu.Unlock()
	return c.TCPConn.Close()
}

type gatedListener struct {
	net.Listener
	gate *connGate
}

func (l *gatedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if admitted := l.gate.admit(conn); admitted != nil {
			return admitted, nil
		}
		_ = conn.Close()
	}
}
