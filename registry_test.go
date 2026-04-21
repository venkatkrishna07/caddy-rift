package caddyrift

import (
	"errors"
	"testing"
)

func TestDeclareAndIsDeclared(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")

	if !r.isDeclared("myapp") {
		t.Fatal("expected myapp to be declared")
	}
	if r.isDeclared("other") {
		t.Fatal("expected other to not be declared")
	}
}

func TestDeclareDuplicate(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")
	r.declare("myapp")

	names := r.declaredNames()
	if len(names) != 1 {
		t.Fatalf("expected 1 declared tunnel, got %d", len(names))
	}
}

func TestClaimUndeclared(t *testing.T) {
	r := newTunnelRegistry()
	_, err := r.claim("notdeclared", nil)
	if !errors.Is(err, ErrTunnelNotDeclared) {
		t.Fatalf("expected ErrTunnelNotDeclared, got %v", err)
	}
}

func TestClaimAndRelease(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")

	id, err := r.claim("myapp", nil)
	if err != nil {
		t.Fatalf("claim failed: %v", err)
	}
	if id == 0 {
		t.Fatal("expected non-zero tunnel ID")
	}

	_, err = r.claim("myapp", nil)
	if !errors.Is(err, ErrTunnelClaimed) {
		t.Fatalf("expected ErrTunnelClaimed, got %v", err)
	}

	r.release("myapp")
	_, err = r.claim("myapp", nil)
	if err != nil {
		t.Fatalf("re-claim after release failed: %v", err)
	}
}

func TestClientForUnclaimed(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")

	if _, ok := r.clientFor("myapp", 50); ok {
		t.Fatal("expected clientFor to return false for unclaimed tunnel")
	}
}

func TestClientForNilConn(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")
	r.claim("myapp", nil)

	if _, ok := r.clientFor("myapp", 50); ok {
		t.Fatal("expected clientFor to return false for nil conn")
	}
}

func TestClaimedTunnelLookup(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")
	id, _ := r.claim("myapp", nil)

	snap, ok := r.tunnelByID(id)
	if !ok {
		t.Fatal("expected to find tunnel by ID after claim")
	}
	if snap.ID != id {
		t.Fatalf("expected tunnel ID %d, got %d", id, snap.ID)
	}
}

func TestTunnelByID(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")
	id, _ := r.claim("myapp", nil)

	snap, ok := r.tunnelByID(id)
	if !ok {
		t.Fatal("expected tunnelByID to find tunnel")
	}
	if snap.ID != id {
		t.Fatalf("expected tunnel ID %d, got %d", id, snap.ID)
	}

	if _, ok := r.tunnelByID(99999); ok {
		t.Fatal("expected tunnelByID to return false for unknown ID")
	}
}

func TestVisitorLimit(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")
	r.claim("myapp", nil)

	snap, ok := r.tunnelByID(1)
	if !ok {
		t.Fatal("expected to find tunnel by ID")
	}
	snap.maxVisitors = 50

	for i := range 50 {
		if !snap.TryAddVisitor() {
			t.Fatalf("TryAddVisitor failed at visitor %d", i+1)
		}
	}

	if snap.TryAddVisitor() {
		t.Fatal("expected TryAddVisitor to fail at capacity")
	}

	snap.VisitorDone()
	if !snap.TryAddVisitor() {
		t.Fatal("expected TryAddVisitor to succeed after VisitorDone")
	}
}

func TestTunnelStateTransitions(t *testing.T) {
	r := newTunnelRegistry()

	if s := r.status("myapp"); s != stateUndeclared {
		t.Fatalf("expected stateUndeclared, got %d", s)
	}

	r.declare("myapp")
	if s := r.status("myapp"); s != stateUnclaimed {
		t.Fatalf("expected stateUnclaimed, got %d", s)
	}

	r.claim("myapp", nil)
	// nil conn: state is claimed but clientFor won't return it
	if s := r.status("myapp"); s != stateClaimed {
		t.Fatalf("expected stateClaimed, got %d", s)
	}
}

func TestReconcile(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("a")
	r.declare("b")
	r.declare("c")

	r.reconcile(map[string]struct{}{
		"a": {},
		"d": {},
	})

	if s := r.status("a"); s != stateUnclaimed {
		t.Fatalf("a: expected unclaimed, got %d", s)
	}
	if s := r.status("b"); s != stateUndeclared {
		t.Fatalf("b: expected undeclared (removed), got %d", s)
	}
	if s := r.status("c"); s != stateUndeclared {
		t.Fatalf("c: expected undeclared (removed), got %d", s)
	}
	if s := r.status("d"); s != stateUnclaimed {
		t.Fatalf("d: expected unclaimed, got %d", s)
	}
}

func TestClaimRemovedFails(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("myapp")
	r.reconcile(map[string]struct{}{})

	_, err := r.claim("myapp", nil)
	if !errors.Is(err, ErrTunnelNotDeclared) {
		t.Fatalf("expected ErrTunnelNotDeclared for removed tunnel, got %v", err)
	}
}

func TestListTunnels(t *testing.T) {
	r := newTunnelRegistry()
	r.declare("a")
	r.declare("b")
	tunnels := r.listTunnels()
	if len(tunnels) != 2 {
		t.Fatalf("expected 2 tunnels, got %d", len(tunnels))
	}
}
