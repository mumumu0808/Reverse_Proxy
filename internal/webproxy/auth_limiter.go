package webproxy

import (
	"hash/maphash"
	"sync"
	"time"

	"andey-proxy/internal/config"
	"andey-proxy/internal/netutil"
)

const (
	basicAuthMaxFailures = 10
	basicAuthWindow      = 5 * time.Minute
	maxBasicAuthEntries  = 4096
)

type basicAuthEntry struct {
	failures int
	until    time.Time // 统计窗口或锁定的结束时间
	last     uint64    // 最近一次错误凭据的哈希
}

// basicAuthLimiter 按“规则 + 来源”统计 BasicAuth 失败：窗口内达到上限即锁定一段时间。
type basicAuthLimiter struct {
	mu        sync.Mutex
	seed      maphash.Seed
	entries   map[string]*basicAuthEntry
	lastPrune time.Time
}

func newBasicAuthLimiter() *basicAuthLimiter {
	return &basicAuthLimiter{seed: maphash.MakeSeed(), entries: make(map[string]*basicAuthEntry)}
}

// check 登记一次凭据校验结果。retry > 0 表示该来源处于锁定期；locked 仅在刚触发锁定时为 true。
func (l *basicAuthLimiter) check(rule *config.SubRule, ip, user, pass string, valid bool, now time.Time) (retry time.Duration, locked bool) {
	if l == nil {
		return 0, false
	}
	key := rule.ID + "\x00" + netutil.ClientKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e != nil && !now.Before(e.until) {
		delete(l.entries, key)
		e = nil
	}
	if e != nil && e.failures >= basicAuthMaxFailures {
		return e.until.Sub(now), false
	}
	if valid {
		delete(l.entries, key)
		return 0, false
	}
	// 重复提交同一组错误凭据（浏览器并发请求、客户端自动重试）没有猜测价值，不重复计数。
	sum := maphash.String(l.seed, user+"\x00"+pass)
	if e != nil && e.last == sum {
		return 0, false
	}
	if e == nil {
		l.makeRoomLocked(now)
		e = &basicAuthEntry{until: now.Add(basicAuthWindow)}
		l.entries[key] = e
	}
	e.last = sum
	e.failures++
	if e.failures >= basicAuthMaxFailures {
		e.until = now.Add(basicAuthWindow)
		return basicAuthWindow, true
	}
	return 0, false
}

// makeRoomLocked 在新增条目前控制容量：定期清理过期项，仍满时从小样本中淘汰失败最少的，
// 避免逐请求全表扫描，也尽量保留已锁定的来源。
func (l *basicAuthLimiter) makeRoomLocked(now time.Time) {
	if now.Sub(l.lastPrune) >= ratePruneInterval {
		l.lastPrune = now
		for key, e := range l.entries {
			if !now.Before(e.until) {
				delete(l.entries, key)
			}
		}
	}
	if len(l.entries) < maxBasicAuthEntries {
		return
	}
	victim, fewest, sampled := "", 0, 0
	for key, e := range l.entries {
		if victim == "" || e.failures < fewest {
			victim, fewest = key, e.failures
		}
		if sampled++; sampled >= 64 {
			break
		}
	}
	delete(l.entries, victim)
}
