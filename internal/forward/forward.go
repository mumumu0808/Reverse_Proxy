// Package forward 实现 TCP/UDP 四层端口转发。
package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"andey-proxy/internal/config"
	"andey-proxy/internal/firewall"
	"andey-proxy/internal/guard"
	"andey-proxy/internal/logcenter"
	"andey-proxy/internal/netutil"
	"andey-proxy/internal/notify"
)

// udpSessionTimeout UDP 会话空闲超时：回包 goroutine 读超时与过期清理共用。
// 定义为包级变量便于测试注入较短值。
var udpSessionTimeout = 90 * time.Second

// Process-wide forwarding budgets, shared by all rules. UDP receive buffers
// alone use up to 16 MiB with this cap. Excess new connections are dropped.
const maxTCPConnections = 256
const maxUDPSessions = 256

// Service 端口转发服务，管理所有规则的监听器。
type Service struct {
	cfg *config.Config

	// FW 可选的防火墙自动放行管理器（main 注入，nil 时跳过）。
	// Start/Reload 后会按 Enabled && AutoFW 的规则上报期望放行集合。
	FW         *firewall.Manager
	Protection *guard.Engine

	mu       sync.Mutex
	lmu      sync.Mutex // 保护 logs，与 mu 分离避免 startRuleLocked 持锁时死锁
	amu      sync.Mutex // 保护 aggs
	wg       sync.WaitGroup
	tcpSlots chan struct{}
	udpSlots chan struct{}
	running  map[string]*ruleRunner // ruleID -> 运行项
	logs     map[string]*RingLog
	aggs     map[string]*connAgg // ruleID -> 连接日志聚合器
}

type ruleRunner struct {
	rule   config.ForwardRule
	cancel context.CancelFunc
	done   chan struct{}
}

func NewService(cfg *config.Config) *Service {
	return &Service{tcpSlots: make(chan struct{}, maxTCPConnections), udpSlots: make(chan struct{}, maxUDPSessions), cfg: cfg, running: make(map[string]*ruleRunner), logs: make(map[string]*RingLog), aggs: make(map[string]*connAgg)}
}

// Start 启动所有已启用规则（监听失败仅记日志，状态由 RuleStatus 反映）。
func (s *Service) Start() {
	s.cfg.RLock()
	rules := append([]config.ForwardRule(nil), s.cfg.Forwards...)
	s.cfg.RUnlock()
	s.mu.Lock()
	for _, rule := range rules {
		if rule.Enabled {
			_ = s.startRuleLocked(rule)
		}
	}
	s.mu.Unlock()
	// firewall 会执行 uci 外部命令，须在 s.mu 锁外调用，避免阻塞整个 Service 锁
	s.syncFirewall()
}

// Stop 停止全部监听器并等待连接排空。
func (s *Service) Stop() {
	s.mu.Lock()
	var done []chan struct{}
	for id, runner := range s.running {
		runner.cancel()
		done = append(done, runner.done)
		delete(s.running, id)
	}
	s.mu.Unlock()
	for _, ch := range done {
		<-ch
	}
	s.wg.Wait()
	// 停止前落盘未汇总的连接统计窗口
	s.flushConnSummaries()
	// 服务整体停止：清空 forward 来源的自动放行规则
	if s.FW != nil {
		s.FW.SetDesiredFrom(firewall.SourceForward, nil)
	}
}

// Reload 按当前配置重算运行状态（配置变更后调用）。
// 有规则监听启动失败时返回聚合错误（如端口被占用），调用方可据此回滚配置。
func (s *Service) Reload() error {
	var errs []string
	for _, err := range s.reload() {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ReloadRule 与 Reload 同样重算全部规则，但只返回指定规则自身的启动错误，
// 其他规则的既有故障不应让本次修改被回滚（其状态由 RuleStatus 反映）。
func (s *Service) ReloadRule(id string) error {
	return s.reload()[id]
}

// reload 重算运行状态并返回各规则的启动错误（规则 ID → 错误）。
func (s *Service) reload() map[string]error {
	s.cfg.RLock()
	rules := append([]config.ForwardRule(nil), s.cfg.Forwards...)
	s.cfg.RUnlock()
	want := make(map[string]config.ForwardRule)
	for _, rule := range rules {
		if rule.Enabled {
			want[rule.ID] = rule
		}
	}
	var stopped []*ruleRunner
	s.mu.Lock()
	for id, runner := range s.running {
		next, ok := want[id]
		if !ok || !reflect.DeepEqual(runner.rule, next) {
			runner.cancel()
			stopped = append(stopped, runner)
			delete(s.running, id)
		}
	}
	s.mu.Unlock()
	for _, runner := range stopped {
		<-runner.done
	}
	errs := make(map[string]error)
	s.mu.Lock()
	for _, rule := range rules {
		if rule.Enabled {
			if _, ok := s.running[rule.ID]; !ok {
				if err := s.startRuleLocked(rule); err != nil {
					errs[rule.ID] = fmt.Errorf("规则 %q: %w", rule.Name, err)
				}
			}
		}
	}
	s.mu.Unlock()
	s.syncFirewall()
	return errs
}

// syncFirewall 按当前配置向防火墙管理器上报 forward 来源的期望放行集合：
// Enabled && AutoFW 的规则，从 Listen（如 ":13389"）解析端口，协议按规则取值。
// 解析失败或非 OpenWrt 环境仅记日志，不影响主流程。
// 调用方须在不持有 s.mu 的状态下调用（firewall 会执行 uci 外部命令）。
func (s *Service) syncFirewall() {
	if s.FW == nil {
		return
	}
	var rules []firewall.Rule
	s.cfg.RLock()
	rulesCfg := append([]config.ForwardRule(nil), s.cfg.Forwards...)
	s.cfg.RUnlock()
	for _, rule := range rulesCfg {
		if !rule.Enabled || !rule.AutoFW {
			continue
		}
		port, err := netutil.ListenPort(rule.Listen)
		if err != nil {
			s.logf(rule.ID, "监听地址 %q 端口解析失败，跳过自动放行: %v", rule.Listen, err)
			continue
		}
		proto := strings.ToLower(rule.Proto)
		if proto == "" {
			proto = "tcp"
		}
		rules = append(rules, firewall.Rule{Key: rule.ID, Port: port, Proto: proto})
	}
	s.FW.SetDesiredFrom(firewall.SourceForward, rules)
}

// Logs 返回规则最近日志。
func (s *Service) Logs(ruleID string) []string {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	if rl, ok := s.logs[ruleID]; ok {
		return rl.Entries()
	}
	return nil
}

// RuleStatus reports whether a configured listener is still running.
func (s *Service) RuleStatus(ruleID string) (string, string) {
	s.mu.Lock()
	runner, ok := s.running[ruleID]
	s.mu.Unlock()
	if !ok {
		return "stopped", "监听未启动"
	}
	select {
	case <-runner.done:
		return "error", "监听启动或运行已停止，请查看日志"
	default:
		return "listening", ""
	}
}

func (s *Service) logf(ruleID, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	level := "info"
	if strings.Contains(msg, "失败") || strings.Contains(msg, "错误") {
		level = "error"
	}
	logcenter.Add("forward", ruleID, "", level, msg)
	s.lmu.Lock()
	rl, ok := s.logs[ruleID]
	if !ok {
		rl = NewRingLog(200)
		s.logs[ruleID] = rl
	}
	s.lmu.Unlock()
	rl.Add(msg)
}

// startRuleLocked 启动单条规则：同步建立监听器，失败时返回错误。
// 调用方须持有 s.mu。
func (s *Service) startRuleLocked(rule config.ForwardRule) error {
	ctx, cancel := context.WithCancel(context.Background())
	proto := strings.ToLower(rule.Proto)

	var tcpLn net.Listener
	var udpLn *net.UDPConn
	if proto == "tcp" || proto == "tcpudp" || proto == "" {
		ln, err := net.Listen("tcp", rule.Listen)
		if err != nil {
			cancel()
			s.logf(rule.ID, "TCP 监听 %s 失败: %v", rule.Listen, err)
			notify.Publish(notify.Event{Type: notify.TypeFwdListenError, Entity: rule.Name, Level: notify.LevelError, Message: fmt.Sprintf("转发规则 %s TCP 监听 %s 失败: %v", rule.Name, rule.Listen, err)})
			return fmt.Errorf("TCP 监听 %s 失败: %w", rule.Listen, err)
		}
		tcpLn = ln
	}
	if proto == "udp" || proto == "tcpudp" {
		laddr, err := net.ResolveUDPAddr("udp", rule.Listen)
		if err == nil {
			udpLn, err = net.ListenUDP("udp", laddr)
		}
		if err != nil {
			if tcpLn != nil {
				tcpLn.Close()
			}
			cancel()
			s.logf(rule.ID, "UDP 监听 %s 失败: %v", rule.Listen, err)
			notify.Publish(notify.Event{Type: notify.TypeFwdListenError, Entity: rule.Name, Level: notify.LevelError, Message: fmt.Sprintf("转发规则 %s UDP 监听 %s 失败: %v", rule.Name, rule.Listen, err)})
			return fmt.Errorf("UDP 监听 %s 失败: %w", rule.Listen, err)
		}
	}

	runner := &ruleRunner{rule: rule, cancel: cancel, done: make(chan struct{})}
	s.running[rule.ID] = runner
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(runner.done)
		var wg sync.WaitGroup
		if tcpLn != nil {
			wg.Add(1)
			go func() { defer wg.Done(); s.serveTCP(ctx, rule, tcpLn) }()
		}
		if udpLn != nil {
			wg.Add(1)
			go func() { defer wg.Done(); s.serveUDP(ctx, rule, udpLn) }()
		}
		wg.Wait()
	}()
	s.logf(rule.ID, "规则 %q 已启动，监听 %s", rule.Name, rule.Listen)
	return nil
}

// idleTimeout 返回规则的 TCP 空闲超时，0 或负值取默认 600 秒。
func idleTimeout(rule config.ForwardRule) time.Duration {
	if rule.IdleTimeout > 0 {
		return time.Duration(rule.IdleTimeout) * time.Second
	}
	return 600 * time.Second
}

// connActivity 记录一条转发连接最近一次收发数据的时间，由两个方向共享：
// 只要任一方向仍在传输，连接就不算空闲（否则单向下载会被误断）。
type connActivity struct {
	timeout time.Duration
	start   time.Time    // 单调时钟基准，避免系统校时影响空闲判断
	last    atomic.Int64 // 距 start 的纳秒数
}

func newConnActivity(timeout time.Duration) *connActivity {
	return &connActivity{timeout: timeout, start: time.Now()}
}

func (a *connActivity) touch() { a.last.Store(int64(time.Since(a.start))) }

// remaining 返回距离空闲超时的剩余时间，<=0 表示已空闲超时。
func (a *connActivity) remaining() time.Duration {
	return a.timeout - (time.Since(a.start) - time.Duration(a.last.Load()))
}

// idleConn 包装连接，读写成功时刷新共享活动时间；读超时后若另一方向仍活跃则继续等待。
// 刻意不实现 ReaderFrom/WriterTo，保证 io.Copy 逐块经过此处。
type idleConn struct {
	conn     net.Conn
	activity *connActivity
}

func (c *idleConn) Read(p []byte) (int, error) {
	for {
		wait := c.activity.remaining()
		if wait <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		c.conn.SetReadDeadline(time.Now().Add(wait))
		n, err := c.conn.Read(p)
		if n > 0 {
			c.activity.touch()
		}
		if n == 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		return n, err
	}
}

func (c *idleConn) Write(p []byte) (int, error) {
	n, err := c.conn.Write(p)
	if n > 0 {
		c.activity.touch()
	}
	return n, err
}

func (s *Service) serveTCP(ctx context.Context, rule config.ForwardRule, ln net.Listener) {
	go func() { <-ctx.Done(); ln.Close() }()
	matcher := guard.CompileIP(rule.IPListMode, rule.IPList)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logf(rule.ID, "Accept 错误: %v", err)
			time.Sleep(time.Second)
			continue
		}
		if ctx.Err() != nil {
			conn.Close()
			continue
		}
		if !reserveSlot(s.tcpSlots) {
			// 预算耗尽时静默关闭会让运维无从察觉容量瓶颈：按窗口聚合并计数。
			addr, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			s.noteCapacityDrop(rule, "TCP 连接", addr)
			conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.tcpSlots }()
			s.handleTCPConn(ctx, rule, conn, matcher)
		}()
	}
}

func (s *Service) handleTCPConn(ctx context.Context, rule config.ForwardRule, src net.Conn, matcher *guard.IPMatcher) {
	defer src.Close()
	srcIP, _, _ := net.SplitHostPort(src.RemoteAddr().String())
	allowed := s.Protection.CheckGlobal(srcIP, "", "tcp", rule.ID) && s.Protection.CheckPolicy(rule.PolicyID, srcIP, "", "tcp", rule.ID)
	if allowed && rule.AccessGroupID != "" {
		allowed = s.Protection.CheckForwardAccess(rule.AccessGroupID, srcIP, rule.ID)
		if !allowed {
			s.Protection.RecordRejection(srcIP, "tcp", rule.ID, "安全组IP授权缺失或失效")
		}
	}
	if allowed && !matcher.Allow(srcIP) {
		s.Protection.RecordRejection(srcIP, "tcp", rule.ID, "本地IP名单拒绝")
		allowed = false
	}
	if !allowed {
		s.noteReject(rule, srcIP)
		return
	}
	dst, target := s.dialTarget(ctx, rule)
	if dst == nil {
		return
	}
	defer dst.Close()
	s.noteConn(rule, srcIP, target, false)

	activity := newConnActivity(idleTimeout(rule))
	client, backend := &idleConn{src, activity}, &idleConn{dst, activity}
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(backend, client)
		s.noteBytes(rule.ID, n, 0)
		// 客户端半关闭（shutdown WR）时向目标传递 EOF，让对端读完请求后完整回写
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(client, backend)
		s.noteBytes(rule.ID, 0, n)
		if tc, ok := src.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	select {
	case <-done:
		// 一侧 copy 结束：等待另一方向完成（半关闭场景）。仍在传输的响应不设总时限，
		// 仅当连接空闲满规则超时才兜底关闭（覆盖对端停止读取、写入阻塞的情况）。
		// 用可停止的 Timer 而非 time.After，避免遗留定时器对象。
		fallback := time.NewTimer(activity.remaining())
		defer fallback.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-fallback.C:
				wait := activity.remaining()
				if wait <= 0 {
					return
				}
				fallback.Reset(wait)
			}
		}
	case <-ctx.Done():
	}
}

// udpSession UDP 会话：客户端地址到目标连接的映射。
// lastSeen 用 atomic 读写：主循环在 mu 内写，回包 goroutine 在 mu 外读。
type udpSession struct {
	dst      *net.UDPConn
	lastSeen atomic.Int64  // UnixNano
	done     chan struct{} // 回包 goroutine 退出时关闭
}

func (s *Service) serveUDP(ctx context.Context, rule config.ForwardRule, ln *net.UDPConn) {
	matcher := guard.CompileIP(rule.IPListMode, rule.IPList)
	go func() { <-ctx.Done(); ln.Close() }()

	resolver := newUDPResolver(ctx, rule.Targets)

	// 会话表：客户端地址 -> 目标连接
	sessions := make(map[string]*udpSession)
	var mu sync.Mutex

	// 过期清理
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				mu.Lock()
				for k, sess := range sessions {
					if time.Since(time.Unix(0, sess.lastSeen.Load())) > udpSessionTimeout {
						// dst 关闭后回包 goroutine 读出错退出并自行 close(done)
						sess.dst.Close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	buf := make([]byte, 64*1024)
	for {
		n, srcAddr, err := ln.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				mu.Lock()
				for _, sess := range sessions {
					sess.dst.Close()
				}
				mu.Unlock()
				<-cleanupDone
				return
			}
			continue
		}
		ip := srcAddr.IP.String()
		allowed := s.Protection.CheckGlobal(ip, "", "udp", rule.ID) && s.Protection.CheckPolicy(rule.PolicyID, ip, "", "udp", rule.ID)
		if allowed && rule.AccessGroupID != "" {
			allowed = s.Protection.CheckForwardAccess(rule.AccessGroupID, ip, rule.ID)
			if !allowed {
				s.Protection.RecordRejection(ip, "udp", rule.ID, "安全组IP授权缺失或失效")
			}
		}
		if allowed && !matcher.Allow(ip) {
			s.Protection.RecordRejection(ip, "udp", rule.ID, "本地IP名单拒绝")
			allowed = false
		}
		if !allowed {
			s.noteReject(rule, srcAddr.IP.String())
			continue
		}
		key := srcAddr.String()
		mu.Lock()
		sess, ok := sessions[key]
		if ok {
			select {
			case <-sess.done:
				// 回包 goroutine 已退出（目标端长期静默等），重建目标连接
				sess.dst.Close()
				delete(sessions, key)
				ok = false
			default:
			}
		}
		if !ok {
			// Failed reply loops release their socket budget immediately, but their
			// lookup entries may remain until cleanup. Bound those entries as well.
			if len(sessions) >= maxUDPSessions {
				for k, old := range sessions {
					select {
					case <-old.done:
						delete(sessions, k)
					default:
					}
				}
				if len(sessions) >= maxUDPSessions {
					mu.Unlock()
					continue
				}
			}
			if !reserveSlot(s.udpSlots) {
				mu.Unlock()
				// 先释放会话锁再记录：noteCapacityDrop 会取聚合锁并可能写日志，
				// 不应压在逐包热路径的临界区里。
				// 同上：UDP 会话预算耗尽也必须可见，否则端口表现为"时通时不通"。
				s.noteCapacityDrop(rule, "UDP 会话", ip)
				continue
			}
			target := pickTarget(rule.Targets)
			taddr, err := resolver.lookup(target)
			if err != nil {
				<-s.udpSlots
				mu.Unlock()
				s.noteDialFail(rule, target, err)
				continue
			}
			dst, err := net.DialUDP("udp", nil, taddr)
			if err != nil {
				<-s.udpSlots
				mu.Unlock()
				s.noteDialFail(rule, target, err)
				continue
			}
			sess = &udpSession{dst: dst, done: make(chan struct{})}
			sess.lastSeen.Store(time.Now().UnixNano())
			sessions[key] = sess
			s.noteConn(rule, srcAddr.IP.String(), target, true)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.udpSlots }()
				s.udpReplyLoop(ctx, rule.ID, ln, srcAddr, sess)
			}()
		}
		sess.lastSeen.Store(time.Now().UnixNano())
		mu.Unlock()
		if m, err := sess.dst.Write(buf[:n]); err == nil {
			s.noteBytes(rule.ID, int64(m), 0)
		}
	}
}

// udpReplyLoop 从目标端读回包并回写客户端。
// 读超时不直接退出：客户端仍活跃则续期继续等回包，否则退出并 close(done)，
// 主循环下次命中该会话时会检测 done 并重建。done 仅由此 goroutine 关闭，不会重复 close。
func (s *Service) udpReplyLoop(ctx context.Context, ruleID string, ln *net.UDPConn, srcAddr *net.UDPAddr, sess *udpSession) {
	defer close(sess.done)
	defer sess.dst.Close()
	rbuf := make([]byte, 64*1024)
	for {
		sess.dst.SetReadDeadline(time.Now().Add(udpSessionTimeout))
		n, err := sess.dst.Read(rbuf)
		if err != nil {
			if nerr, ok := err.(net.Error); ok && nerr.Timeout() && ctx.Err() == nil {
				if time.Since(time.Unix(0, sess.lastSeen.Load())) < udpSessionTimeout {
					continue
				}
			}
			return
		}
		if _, err := ln.WriteToUDP(rbuf[:n], srcAddr); err == nil {
			s.noteBytes(ruleID, 0, int64(n))
		}
	}
}

// dialTarget 从随机目标开始依次尝试，单个目标故障时切换到下一个；全部失败返回 nil。
// 此时尚未转发任何数据，重试不会造成重复请求。
func (s *Service) dialTarget(ctx context.Context, rule config.ForwardRule) (net.Conn, string) {
	n := len(rule.Targets)
	if n == 0 {
		return nil, ""
	}
	start := rand.IntN(n)
	for i := range n {
		target := rule.Targets[(start+i)%n]
		conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", target)
		if err == nil {
			return conn, target
		}
		if ctx.Err() != nil {
			return nil, ""
		}
		s.noteDialFail(rule, target, err)
	}
	return nil, ""
}

// pickTarget 随机取一个目标（简单负载均衡）。
func pickTarget(targets []string) string {
	if len(targets) == 0 {
		return ""
	}
	return targets[time.Now().UnixNano()%int64(len(targets))]
}

func reserveSlot(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}
