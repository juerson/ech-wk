package core

// 统一日志:分级 + 标签 + 限频。
//
// 设计目标:
//   - 默认 info:只输出用户真正需要看的内容(启动/规则/广告过滤/重拨/警告/额度)。
//   - debug 才输出每条连接的建立/断开、SOCKS5/HTTP 请求行、分流判定等高频日志。
//   - 不写任何日志文件:日志经 logSink 交给 GUI 回调;未设置时走标准 log(stderr)。
//   - 开发时用 ECH_LOG_LEVEL=debug 临时打开详细日志,不改 GUI。

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type logLevel int32

const (
	levelError logLevel = iota + 1
	levelWarn
	levelInfo
	levelDebug
)

var currentLogLevel atomic.Int32

var (
	logSinkMu sync.RWMutex
	logSink   func(string)
)

func init() {
	currentLogLevel.Store(int32(levelInfo))
	if v := strings.TrimSpace(os.Getenv("ECH_LOG_LEVEL")); v != "" {
		if lv, ok := parseLogLevel(v); ok {
			currentLogLevel.Store(int32(lv))
		}
	}
}

func parseLogLevel(s string) (logLevel, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "error", "err":
		return levelError, true
	case "warn", "warning":
		return levelWarn, true
	case "info":
		return levelInfo, true
	case "debug", "trace":
		return levelDebug, true
	default:
		return levelInfo, false
	}
}

// SetLogLevel 供宿主设置日志级别(error/warn/info/debug);未调用时默认 info。
// GUI 目前不调用它,保留给需要时使用。
func SetLogLevel(s string) bool {
	lv, ok := parseLogLevel(s)
	if ok {
		currentLogLevel.Store(int32(lv))
	}
	return ok
}

func setLogSink(fn func(string)) {
	logSinkMu.Lock()
	logSink = fn
	logSinkMu.Unlock()
}

func logEnabled(lv logLevel) bool {
	return int32(lv) <= currentLogLevel.Load()
}

func logAt(lv logLevel, tag, format string, args ...interface{}) {
	if !logEnabled(lv) {
		return
	}
	msg := fmt.Sprintf(format, args...)
	var line string
	switch lv {
	case levelError:
		line = fmt.Sprintf("[错误] [%s] %s", tag, msg)
	case levelWarn:
		line = fmt.Sprintf("[警告] [%s] %s", tag, msg)
	case levelDebug:
		line = fmt.Sprintf("[调试] [%s] %s", tag, msg)
	default:
		line = fmt.Sprintf("[%s] %s", tag, msg)
	}
	logSinkMu.RLock()
	sink := logSink
	logSinkMu.RUnlock()
	if sink != nil {
		sink(line)
	} else {
		log.Print(line)
	}
}

func logInfo(tag, format string, args ...interface{})  { logAt(levelInfo, tag, format, args...) }
func logWarn(tag, format string, args ...interface{})  { logAt(levelWarn, tag, format, args...) }
func logError(tag, format string, args ...interface{}) { logAt(levelError, tag, format, args...) }
func logDebug(tag, format string, args ...interface{}) { logAt(levelDebug, tag, format, args...) }

type rateLimiter struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{last: make(map[string]time.Time)}
}

func (r *rateLimiter) allow(key string, interval time.Duration) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.last[key]; ok && now.Sub(t) < interval {
		return false
	}
	r.last[key] = now
	if len(r.last) > 1024 {
		for k, t := range r.last {
			if now.Sub(t) > interval*2 {
				delete(r.last, k)
			}
		}
	}
	return true
}

var (
	dialFailLimiter = newRateLimiter()
	redialLimiter   = newRateLimiter()
	adBlockLimiter  = newRateLimiter()
	dnsFailLimiter  = newRateLimiter()
	echFailLimiter  = newRateLimiter()
)

func logRateLimited(lv logLevel, limiter *rateLimiter, key string, interval time.Duration, tag, format string, args ...interface{}) {
	if !logEnabled(lv) {
		return
	}
	if !limiter.allow(key, interval) {
		return
	}
	logAt(lv, tag, format, args...)
}

func logAdBlocked(host string) {
	if !adBlockLimiter.allow(host, 60*time.Second) {
		return
	}
	logInfo("广告过滤", "%s", host)
}
