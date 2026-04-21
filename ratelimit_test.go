package caddyrift

import (
	"testing"
	"time"
)

func TestAuthRateLimiterAllowsInitial(t *testing.T) {
	rl := newAuthRateLimiter(5, 30*time.Second)
	if !rl.allow("10.0.0.1") {
		t.Fatal("expected first attempt to be allowed")
	}
}

func TestAuthRateLimiterBlocksAfterMax(t *testing.T) {
	rl := newAuthRateLimiter(3, 30*time.Second)
	for range 3 {
		rl.recordFailure("10.0.0.1")
	}
	if rl.allow("10.0.0.1") {
		t.Fatal("expected IP to be blocked after 3 failures")
	}
}

func TestAuthRateLimiterDoesNotBlockOtherIPs(t *testing.T) {
	rl := newAuthRateLimiter(3, 30*time.Second)
	for range 3 {
		rl.recordFailure("10.0.0.1")
	}
	if !rl.allow("10.0.0.2") {
		t.Fatal("expected different IP to be allowed")
	}
}

func TestAuthRateLimiterResetsAfterWindow(t *testing.T) {
	rl := newAuthRateLimiter(3, 50*time.Millisecond)
	for range 3 {
		rl.recordFailure("10.0.0.1")
	}
	if rl.allow("10.0.0.1") {
		t.Fatal("expected IP to be blocked")
	}
	time.Sleep(60 * time.Millisecond)
	if !rl.allow("10.0.0.1") {
		t.Fatal("expected IP to be allowed after window expires")
	}
}

func TestAuthRateLimiterCleanupEvictsExpired(t *testing.T) {
	rl := newAuthRateLimiter(3, 50*time.Millisecond)
	rl.cleanupThreshold = 5

	// Fill with expired entries
	for i := range 6 {
		rl.recordFailure("10.0.0." + string(rune('0'+i)))
	}
	time.Sleep(60 * time.Millisecond)

	// Next call triggers cleanup
	rl.allow("10.0.0.99")

	rl.mu.Lock()
	remaining := len(rl.failures)
	rl.mu.Unlock()

	if remaining != 0 {
		t.Fatalf("expected 0 entries after cleanup, got %d", remaining)
	}
}

func TestAuthRateLimiterResetOnSuccess(t *testing.T) {
	rl := newAuthRateLimiter(3, 30*time.Second)
	rl.recordFailure("10.0.0.1")
	rl.recordFailure("10.0.0.1")
	rl.recordSuccess("10.0.0.1")
	if !rl.allow("10.0.0.1") {
		t.Fatal("expected IP to be allowed after success reset")
	}
}
