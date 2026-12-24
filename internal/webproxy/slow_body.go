package webproxy

import (
	"io"
	"net/http"
	"sync"
	"time"
)

var (
	// bodyStallTimeout 是已声明长度的请求体两次收到数据之间的最长间隔。
	bodyStallTimeout = 120 * time.Second
	// bodyDrainTimeout 是响应结束后等待客户端发完剩余请求体的最长时间。
	bodyDrainTimeout = 10 * time.Second
)

// stallGuardBody 让长时间没有进展的上传超时断开，持续传输则不受总时长限制。
// 只用于声明了 Content-Length 的请求：gRPC、流式上传等未知长度的请求体
// 可能合法地长时间静默。
type stallGuardBody struct {
	io.ReadCloser
	controller *http.ResponseController
	http2      bool

	mu   sync.Mutex
	done bool // 已读完或已关闭，之后不得再改动连接期限
}

func guardStalledBody(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > 0 && r.Body != nil && r.Body != http.NoBody {
		r.Body = &stallGuardBody{ReadCloser: r.Body, controller: http.NewResponseController(w), http2: r.ProtoMajor >= 2}
	}
}

func (b *stallGuardBody) Read(p []byte) (int, error) {
	b.setDeadline(time.Now().Add(bodyStallTimeout), false)
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.setDeadline(time.Time{}, true)
	} else if err == nil && b.http2 {
		// HTTP/2 的期限是主动计时器，后端处理较慢时会误断；HTTP/1 只在读取时
		// 检查期限，保留它可避免 net/http 收尾读取剩余数据时无限等待。
		b.setDeadline(time.Time{}, false)
	}
	return n, err
}

func (b *stallGuardBody) setDeadline(t time.Time, done bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done {
		return
	}
	_ = b.controller.SetReadDeadline(t)
	b.done = done
}

func (b *stallGuardBody) Close() error {
	// 反向代理的传输协程可能仍在读取；先缩短期限再关闭，避免等满整个停滞时限。
	b.setDeadline(time.Now().Add(bodyDrainTimeout), true)
	return b.ReadCloser.Close()
}

// limitBodyDrain 在处理结束时为 HTTP/1 连接设置收尾期限：net/http 会读取客户端
// 尚未发完的请求体以复用连接，没有期限时停滞的客户端可永久占住连接。
// 下一个请求开始等待时，net/http 会以 IdleTimeout 重设期限。
func limitBodyDrain(w http.ResponseWriter, r *http.Request, contentLength int64) {
	if contentLength != 0 && r.ProtoMajor < 2 {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyDrainTimeout))
	}
}
