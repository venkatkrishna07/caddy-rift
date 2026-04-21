package caddyrift

// TODO : Revist this logic , lazy clean up is fine but can be done in a better way
import (
	"sync"
	"time"
)

type authRateLimiter struct {
	mu       sync.Mutex
	failures map[string]*ipFailureRecord
	maxFails int
	window   time.Duration
}

type ipFailureRecord struct {
	count   int
	firstAt time.Time
}

func newAuthRateLimiter(maxFails int, window time.Duration) *authRateLimiter {
	return &authRateLimiter{
		failures: make(map[string]*ipFailureRecord),
		maxFails: maxFails,
		window:   window,
	}
}

func (rl *authRateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rec, ok := rl.failures[ip]
	if !ok {
		return true
	}
	if time.Since(rec.firstAt) > rl.window {
		delete(rl.failures, ip)
		return true
	}
	return rec.count < rl.maxFails
}

func (rl *authRateLimiter) recordFailure(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rec, ok := rl.failures[ip]
	if !ok || time.Since(rec.firstAt) > rl.window {
		rl.failures[ip] = &ipFailureRecord{count: 1, firstAt: time.Now()}
		return
	}
	rec.count++
}

func (rl *authRateLimiter) recordSuccess(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.failures, ip)
}
