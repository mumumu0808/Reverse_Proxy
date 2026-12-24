package guard

import (
	"errors"
	"io"
	"sync"
	"time"

	"andey-proxy/internal/netutil"
)

const (
	wafBodyTimeout = 10 * time.Second
	// 慢速请求几乎不占内存，因此以实际缓冲字节数约束总量，读取者数量只防连接堆积。
	maxWAFBodyBytes        = 16 << 20
	maxWAFBodyReaders      = 256
	maxWAFBodyReadersPerIP = 8
)

var errWAFBodyBudget = errors.New("WAF body budget exhausted")

// wafBodyPool 约束等待 WAF 检测的请求体读取：总数、单一来源数与缓冲字节数。
type wafBodyPool struct {
	mu      sync.Mutex
	readers int
	perIP   map[string]int
	bytes   int64
}

var wafBodies = &wafBodyPool{perIP: make(map[string]int)}

func (p *wafBodyPool) acquire(ip string) (func(), bool) {
	key := netutil.ClientKey(ip)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readers >= maxWAFBodyReaders || p.perIP[key] >= maxWAFBodyReadersPerIP {
		return nil, false
	}
	p.readers++
	p.perIP[key]++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.readers--
		if p.perIP[key]--; p.perIP[key] <= 0 {
			delete(p.perIP, key)
		}
	}, true
}

func (p *wafBodyPool) reserve(n int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bytes+n > maxWAFBodyBytes {
		return false
	}
	p.bytes += n
	return true
}

func (p *wafBodyPool) free(n int64) {
	p.mu.Lock()
	p.bytes -= n
	p.mu.Unlock()
}

// replayBody 向后续处理器重放已缓冲的请求体，读完即丢弃缓冲并归还额度。
type replayBody struct {
	data []byte
	done func()
}

func newReplayBody(data []byte, done func()) *replayBody {
	if len(data) == 0 {
		done()
	}
	return &replayBody{data: data, done: done}
}

func (b *replayBody) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	if b.data = b.data[n:]; len(b.data) == 0 {
		b.data = nil
		b.done()
	}
	return n, nil
}

// read 最多读取 limit 字节。返回的每个字节都已计入预算，调用方用完后须 free(len(body))。
func (p *wafBodyPool) read(r io.Reader, limit int64) ([]byte, error) {
	var body []byte
	chunk := make([]byte, 4<<10)
	for int64(len(body)) < limit {
		n, err := r.Read(chunk[:min(int64(len(chunk)), limit-int64(len(body)))])
		if n > 0 {
			if !p.reserve(int64(n)) {
				return body, errWAFBodyBudget
			}
			body = append(body, chunk[:n]...)
		}
		if err == io.EOF {
			return body, nil
		}
		if err != nil {
			return body, err
		}
	}
	return body, nil
}
