package caddyrift

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/venkatkrishna07/caddy-rift/proto"
)

// TCPTunnelConfig declares a TCP tunnel in the Caddyfile.
type TCPTunnelConfig struct {
	Name string `json:"name"`
	Port int    `json:"port"`
	Bind string `json:"bind,omitempty"`
}

// tcpTunnel manages a single TCP tunnel listener.
type tcpTunnel struct {
	name     string
	port     int
	bind     string
	listener net.Listener
	app      *App
}

// serveTCP binds the port and accepts visitor connections until ctx is cancelled.
func (t *tcpTunnel) serveTCP(ctx context.Context) {
	log := t.app.logger.With(zap.String("tunnel", t.name), zap.Int("port", t.port))

	bind := t.bind
	if bind == "" {
		bind = "0.0.0.0"
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bind, t.port))
	if err != nil {
		log.Error("TCP tunnel bind failed", zap.Error(err))
		return
	}
	t.listener = ln
	log.Info("TCP tunnel listener started")

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		visitor, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Error("TCP accept error", zap.Error(err))
			return
		}

		visitorIP := extractIP(visitor.RemoteAddr())
		if !t.app.allowConn(visitorIP) {
			log.Debug("TCP visitor rejected — per-IP limit",
				zap.String("ip", visitorIP),
			)
			_ = visitor.Close()
			continue
		}

		t.app.workers.Go(fmt.Sprintf("tcp-visitor-%s-%s", t.name, visitor.RemoteAddr()), func() {
			defer t.app.releaseConn(visitorIP)
			t.handleVisitor(ctx, visitor, log)
		})
	}
}

func (t *tcpTunnel) handleVisitor(ctx context.Context, visitor net.Conn, log *zap.Logger) {
	defer visitor.Close()

	snap, ok := t.app.registry.clientFor(t.name, t.app.MaxVisitors)
	if !ok {
		log.Debug("TCP visitor rejected — tunnel not claimed")
		return
	}
	if !snap.TryAddVisitor() {
		log.Debug("TCP visitor rejected — at capacity")
		return
	}
	defer snap.VisitorDone()

	openCtx, openCancel := context.WithTimeout(ctx, 10*time.Second)
	defer openCancel()

	stream, err := snap.Conn.OpenStreamSync(openCtx)
	if err != nil {
		log.Error("open QUIC stream for TCP visitor", zap.Error(err))
		return
	}

	// Write tunnel header with short deadline.
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	if err := proto.WriteHeader(stream, proto.TunnelHeader{TunnelID: snap.ID}); err != nil {
		log.Error("write TCP tunnel header", zap.Error(err))
		_ = stream.Close()
		return
	}
	// Set stream timeout for the relay phase.
	if t.app.streamTimeout > 0 {
		_ = stream.SetDeadline(time.Now().Add(t.app.streamTimeout))
	} else {
		_ = stream.SetDeadline(time.Time{})
	}

	// Bidirectional relay between visitor TCP and QUIC stream.
	biRelay(visitor, stream, log)
}

// biRelay copies data bidirectionally between a and b until either side closes.
func biRelay(a io.ReadWriteCloser, b io.ReadWriteCloser, log *zap.Logger) {
	var wg sync.WaitGroup
	wg.Add(2)

	copy := func(dst io.WriteCloser, src io.Reader, direction string) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		if _, err := io.CopyBuffer(dst, src, buf); err != nil {
			log.Debug("relay copy ended", zap.String("dir", direction), zap.Error(err))
		}
		_ = dst.Close()
	}

	go copy(a, b, "stream→visitor")
	go copy(b, a, "visitor→stream")

	wg.Wait()
}
