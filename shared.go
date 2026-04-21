package caddyrift

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

var (
	sharedMu sync.Mutex
	shared   = map[string]*sharedState{}
)

// sharedState holds the QUIC listener and registry that survive across Caddy reloads.
type sharedState struct {
	listener  *quic.Listener
	transport *quic.Transport
	registry  *tunnelRegistry
	refCount  int
}

// getOrCreateRegistry returns the existing shared registry for addr, or a new one.
func getOrCreateRegistry(addr string) *tunnelRegistry {
	if addr == "" {
		addr = ":4443"
	}
	sharedMu.Lock()
	defer sharedMu.Unlock()
	if s, ok := shared[addr]; ok {
		return s.registry
	}
	return newTunnelRegistry()
}

// acquireShared returns the shared state for the given address, creating it if needed.
// The registry persists across reloads. The QUIC listener is only created on first acquire.
func acquireShared(addr string, tlsCfg *tls.Config, reg *tunnelRegistry) (*sharedState, error) {
	sharedMu.Lock()
	defer sharedMu.Unlock()

	if s, ok := shared[addr]; ok {
		s.refCount++
		return s, nil
	}

	tlsCfg = tlsCfg.Clone()
	tlsCfg.NextProtos = []string{"rift-v1"}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve listen addr: %w", err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("bind UDP %s: %w", addr, err)
	}

	tr := &quic.Transport{
		Conn: udpConn,
	}
	ln, err := tr.Listen(tlsCfg, &quic.Config{
		MaxIdleTimeout:    30 * time.Second,
		KeepAlivePeriod:   15 * time.Second,
		MaxIncomingStreams: 1000,
		Allow0RTT:         false,
	})
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("QUIC listen: %w", err)
	}

	s := &sharedState{
		listener:  ln,
		transport: tr,
		registry:  reg,
		refCount:  1,
	}
	shared[addr] = s
	return s, nil
}

// releaseShared decrements the refcount. When it reaches 0, the listener is closed
// and the state is removed.
func releaseShared(addr string) {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	s, ok := shared[addr]
	if !ok {
		return
	}
	s.refCount--
	if s.refCount <= 0 {
		_ = s.listener.Close()
		_ = s.transport.Close()
		delete(shared, addr)
	}
}
