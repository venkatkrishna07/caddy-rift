package caddyrift

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"

	"github.com/venkatkrishna07/caddy-rift/proto"
)

func init() {
	caddy.RegisterModule(Transport{})
}

// Transport implements a Caddy reverse_proxy transport that proxies
// HTTP requests over QUIC data streams to rift tunnel clients.
type Transport struct {
	Tunnel string `json:"tunnel"`

	app    *App
	logger *zap.Logger
}

func (Transport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.reverse_proxy.transport.rift",
		New: func() caddy.Module { return new(Transport) },
	}
}

func (t *Transport) Provision(ctx caddy.Context) error {
	t.logger = ctx.Logger()

	appIface, err := ctx.App("rift")
	if err != nil {
		return fmt.Errorf("rift app not loaded — add a global 'rift' block to your Caddyfile: %w", err)
	}
	t.app = appIface.(*App)

	if t.Tunnel == "" {
		return fmt.Errorf("tunnel name is required")
	}

	t.app.registry.declare(t.Tunnel)
	t.logger.Info("tunnel declared", zap.String("tunnel", t.Tunnel))
	return nil
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch t.app.registry.status(t.Tunnel) {
	case stateUndeclared:
		return nil, fmt.Errorf("tunnel %q is not declared", t.Tunnel)
	case stateUnclaimed:
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Status:     "503 Service Unavailable",
			Header:     http.Header{"X-Rift-Status": {"unclaimed"}},
			Body:       http.NoBody,
			Request:    req,
		}, nil
	case stateDeprecated:
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Status:     "502 Bad Gateway",
			Header:     http.Header{"X-Rift-Status": {"deprecated"}},
			Body:       http.NoBody,
			Request:    req,
		}, nil
	}

	tun, ok := t.app.registry.clientFor(t.Tunnel, t.app.MaxVisitors)
	if !ok {
		return nil, fmt.Errorf("tunnel %q is not connected", t.Tunnel)
	}

	if !tun.TryAddVisitor() {
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Status:     "503 Service Unavailable",
			Header:     http.Header{"X-Rift-Status": {"at-capacity"}},
			Body:       http.NoBody,
			Request:    req,
		}, nil
	}

	start := time.Now()
	metricStreamsActive.WithLabelValues(t.Tunnel).Inc()

	stream, err := t.openStream(req.Context(), tun.Conn, tun.ID)
	if err != nil {
		tun.VisitorDone()
		metricStreamsActive.WithLabelValues(t.Tunnel).Dec()
		metricRequests.WithLabelValues(t.Tunnel, "error").Inc()
		return nil, err
	}

	// Context cancellation watcher: when the visitor disconnects (browser tab closed,
	// curl killed, etc.), cancel the QUIC stream immediately. Without this, zombie
	// streams linger until QUIC idle timeout.
	t.app.workers.Go(fmt.Sprintf("ctx-watch-%s-%d", t.Tunnel, stream.StreamID()), func() {
		select {
		case <-req.Context().Done():
			stream.CancelRead(0)
			stream.CancelWrite(0)
		case <-stream.Context().Done():
		}
	})

	outReq := t.prepareRequest(req)

	if err := outReq.Write(stream); err != nil {
		_ = stream.Close()
		tun.VisitorDone()
		metricStreamsActive.WithLabelValues(t.Tunnel).Dec()
		return nil, fmt.Errorf("write request to tunnel: %w", err)
	}

	streamBuf := bufio.NewReader(stream)
	resp, err := http.ReadResponse(streamBuf, req)
	if err != nil {
		_ = stream.Close()
		tun.VisitorDone()
		metricStreamsActive.WithLabelValues(t.Tunnel).Dec()
		return nil, fmt.Errorf("read response from tunnel: %w", err)
	}

	metricRequestDuration.WithLabelValues(t.Tunnel).Observe(time.Since(start).Seconds())
	metricRequests.WithLabelValues(t.Tunnel, strconv.Itoa(resp.StatusCode)).Inc()

	isUpgrade := resp.StatusCode == http.StatusSwitchingProtocols

	resp.Body = &streamBody{
		ReadCloser: resp.Body,
		stream:     stream,
		tunnel:     t.Tunnel,
		tun:        &tun,
		isUpgrade:  isUpgrade,
		logger:     t.logger,
	}
	return resp, nil
}

// openStream opens a QUIC data stream with timeout and writes the tunnel header.
func (t *Transport) openStream(ctx context.Context, conn *quic.Conn, tunnelID uint32) (*quic.Stream, error) {
	openCtx, openCancel := context.WithTimeout(ctx, 10*time.Second)
	defer openCancel()

	stream, err := conn.OpenStreamSync(openCtx)
	if err != nil {
		return nil, fmt.Errorf("open QUIC stream: %w", err)
	}

	if t.app.streamTimeout > 0 {
		_ = stream.SetDeadline(time.Now().Add(t.app.streamTimeout))
	}

	if err := proto.WriteHeader(stream, proto.TunnelHeader{TunnelID: tunnelID}); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("write tunnel header: %w", err)
	}

	return stream, nil
}

// prepareRequest normalizes the request for HTTP/1.1 serialization over the QUIC stream.
func (t *Transport) prepareRequest(req *http.Request) *http.Request {
	outReq := req.Clone(req.Context())
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = req.Host
	}
	outReq.RequestURI = ""
	outReq.Proto = "HTTP/1.1"
	outReq.ProtoMajor = 1
	outReq.ProtoMinor = 1

	// Preserve WebSocket upgrade headers for the tunnel client.
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		outReq.Header.Set("Connection", "Upgrade")
		outReq.Header.Set("Upgrade", "websocket")
	}

	return outReq
}

// streamBody wraps a response body, manages cleanup of the QUIC stream,
// and handles bidirectional WebSocket/upgrade traffic.
type streamBody struct {
	io.ReadCloser
	stream    *quic.Stream
	tunnel    string
	tun       *tunnelSnapshot
	isUpgrade bool
	logger    *zap.Logger
	once      sync.Once
}

// Write enables bidirectional traffic for WebSocket upgrades.
// Caddy's reverse_proxy writes WebSocket frames from the visitor back through
// the response body writer when the backend returns 101.
func (b *streamBody) Write(p []byte) (int, error) {
	return b.stream.Write(p)
}

func (b *streamBody) Close() error {
	var bodyErr error
	b.once.Do(func() {
		bodyErr = b.ReadCloser.Close()
		_ = b.stream.Close()
		b.tun.VisitorDone()
		metricStreamsActive.WithLabelValues(b.tunnel).Dec()
	})
	return bodyErr
}

var _ http.RoundTripper = (*Transport)(nil)

// TLSEnabled returns false because the "upstream" is a QUIC stream, not a TCP
// connection. QUIC mandates TLS 1.3 at the transport layer — adding Caddy's
// upstream TLS on top would be double encryption with no benefit.
func (t *Transport) TLSEnabled() bool { return false }

// EnableTLS is a no-op. Caddy calls this to configure TLS for upstream connections,
// but our upstream is a QUIC data stream which already provides TLS 1.3 encryption
// between Caddy and the rift client. The QUIC TLS is configured separately via
// tls_cert/tls_key in the rift global block.
func (t *Transport) EnableTLS(_ *reverseproxy.TLSConfig) error { return nil }

// Cleanup is called when Caddy shuts down or reloads. Stream cleanup is handled
// per-request via streamBody.Close() and the context cancellation watcher.
func (t *Transport) Cleanup() error { return nil }
