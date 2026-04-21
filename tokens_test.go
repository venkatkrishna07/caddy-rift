package caddyrift

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// --- JSON backend tests ---

func TestJSONTokenIssueAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	ts, err := newJSONTokenStore(path)
	if err != nil {
		t.Fatalf("newJSONTokenStore: %v", err)
	}
	testTokenIssueAndValidate(t, ts)
}

func TestJSONTokenExpiry(t *testing.T) {
	ts, _ := newJSONTokenStore("")
	testTokenExpiry(t, ts)
}

func TestJSONTokenRevoke(t *testing.T) {
	ts, _ := newJSONTokenStore("")
	testTokenRevoke(t, ts)
}

func TestJSONTokenList(t *testing.T) {
	ts, _ := newJSONTokenStore("")
	testTokenList(t, ts)
}

func TestJSONTokenPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")

	ts, _ := newJSONTokenStore(path)
	token, _ := ts.Issue("persist-test", 0, nil)

	ts2, err := newJSONTokenStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	info, ok := ts2.Validate(context.Background(), token)
	if !ok {
		t.Fatal("expected token to survive reload")
	}
	if info.Name != "persist-test" {
		t.Errorf("Name = %q, want %q", info.Name, "persist-test")
	}

	fi, _ := os.Stat(path)
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("token file permissions %04o too permissive", fi.Mode().Perm())
	}
}

func TestJSONTokenRevokePersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")

	ts, _ := newJSONTokenStore(path)
	token, _ := ts.Issue("revoke-persist", 0, nil)
	if err := ts.Revoke("revoke-persist"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	ts2, _ := newJSONTokenStore(path)
	_, ok := ts2.Validate(context.Background(), token)
	if ok {
		t.Fatal("revoked token should not survive reload")
	}
}

// --- BBolt backend tests ---

func TestBBoltTokenIssueAndValidate(t *testing.T) {
	ts := newTestBBoltStore(t)
	testTokenIssueAndValidate(t, ts)
}

func TestBBoltTokenExpiry(t *testing.T) {
	ts := newTestBBoltStore(t)
	testTokenExpiry(t, ts)
}

func TestBBoltTokenRevoke(t *testing.T) {
	ts := newTestBBoltStore(t)
	testTokenRevoke(t, ts)
}

func TestBBoltTokenList(t *testing.T) {
	ts := newTestBBoltStore(t)
	testTokenList(t, ts)
}

func TestBBoltTokenPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.db")

	ts, _ := newBBoltTokenStore(path)
	token, _ := ts.Issue("persist-test", 0, nil)
	ts.Close()

	ts2, err := newBBoltTokenStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	defer ts2.Close()
	info, ok := ts2.Validate(context.Background(), token)
	if !ok {
		t.Fatal("expected token to survive reload")
	}
	if info.Name != "persist-test" {
		t.Errorf("Name = %q, want %q", info.Name, "persist-test")
	}
}

func newTestBBoltStore(t *testing.T) *bboltTokenStore {
	t.Helper()
	dir := t.TempDir()
	ts, err := newBBoltTokenStore(filepath.Join(dir, "tokens.db"))
	if err != nil {
		t.Fatalf("newBBoltTokenStore: %v", err)
	}
	t.Cleanup(func() { ts.Close() })
	return ts
}

// --- Shared test logic (interface-based) ---

func testTokenIssueAndValidate(t *testing.T, ts TokenStore) {
	t.Helper()
	token, err := ts.Issue("test-app", 1*time.Hour, nil)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if token == "" {
		t.Fatal("expected non-empty token")
	}
	info, ok := ts.Validate(context.Background(), token)
	if !ok {
		t.Fatal("expected token to be valid")
	}
	if info.Name != "test-app" {
		t.Errorf("Name = %q, want %q", info.Name, "test-app")
	}
}

func testTokenExpiry(t *testing.T, ts TokenStore) {
	t.Helper()
	token, _ := ts.Issue("expiring", 1*time.Millisecond, nil)
	time.Sleep(5 * time.Millisecond)
	_, ok := ts.Validate(context.Background(), token)
	if ok {
		t.Fatal("expected expired token to be invalid")
	}
}

func testTokenRevoke(t *testing.T, ts TokenStore) {
	t.Helper()
	token, _ := ts.Issue("revokeme", 0, nil)
	if err := ts.Revoke("revokeme"); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	_, ok := ts.Validate(context.Background(), token)
	if ok {
		t.Fatal("expected revoked token to be invalid")
	}
	if err := ts.Revoke("revokeme"); err == nil {
		t.Fatal("expected second revoke to return error")
	}
}

func testTokenList(t *testing.T, ts TokenStore) {
	t.Helper()
	ts.Issue("a", 0, nil)
	ts.Issue("b", 0, []string{"tunnel-b"})
	list := ts.List()
	if len(list) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(list))
	}
	for _, info := range list {
		if info.TokenHash != "" {
			t.Error("list should not expose token hashes")
		}
	}
}

func testTokenDuplicateName(t *testing.T, ts TokenStore) {
	t.Helper()
	_, err := ts.Issue("dup-test", 0, nil)
	if err != nil {
		t.Fatalf("first issue: %v", err)
	}
	_, err = ts.Issue("dup-test", 0, nil)
	if err == nil {
		t.Fatal("expected error when issuing token with duplicate name")
	}
}

func TestJSONTokenDuplicateName(t *testing.T) {
	ts, _ := newJSONTokenStore("")
	testTokenDuplicateName(t, ts)
}

func TestBBoltTokenDuplicateName(t *testing.T) {
	ts := newTestBBoltStore(t)
	testTokenDuplicateName(t, ts)
}

func testTokenCleanupExpired(t *testing.T, ts TokenStore) {
	t.Helper()
	ts.Issue("permanent", 0, nil)
	ts.Issue("expiring", 1*time.Millisecond, nil)
	time.Sleep(5 * time.Millisecond)

	cleaned := ts.CleanExpired()
	if cleaned != 1 {
		t.Fatalf("expected 1 cleaned, got %d", cleaned)
	}
	list := ts.List()
	if len(list) != 1 {
		t.Fatalf("expected 1 token remaining, got %d", len(list))
	}
	if list[0].Name != "permanent" {
		t.Errorf("expected permanent token to remain, got %q", list[0].Name)
	}
}

func TestJSONTokenCleanupExpired(t *testing.T) {
	ts, _ := newJSONTokenStore("")
	testTokenCleanupExpired(t, ts)
}

func TestBBoltTokenCleanupExpired(t *testing.T) {
	ts := newTestBBoltStore(t)
	testTokenCleanupExpired(t, ts)
}

// --- ACL tests ---

func TestCheckACL(t *testing.T) {
	tests := []struct {
		name     string
		acl      []string
		tunnel   string
		expected bool
	}{
		{"empty acl allows all", nil, "anything", true},
		{"exact match", []string{"myapp"}, "myapp", true},
		{"no match", []string{"myapp"}, "other", false},
		{"glob match", []string{"team-a-*"}, "team-a-dashboard", true},
		{"glob no match", []string{"team-a-*"}, "team-b-dashboard", false},
		{"multiple patterns", []string{"app1", "app2"}, "app2", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info := &TokenInfo{AllowedTunnels: tc.acl}
			if got := checkACL(info, tc.tunnel); got != tc.expected {
				t.Errorf("checkACL(%v, %q) = %v, want %v", tc.acl, tc.tunnel, got, tc.expected)
			}
		})
	}
}
