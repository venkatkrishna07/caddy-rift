package caddyrift

import (
	"fmt"
	"strconv"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func init() {
	httpcaddyfile.RegisterGlobalOption("rift", parseRiftGlobalOption)
}

// parseRiftGlobalOption parses the global rift block:
//
//	{
//	    rift {
//	        listen :4443
//	        dev
//	        tls_cert /path/to/cert.pem
//	        tls_key  /path/to/key.pem
//	        max_conns_per_ip 5
//	        max_tunnels_per_conn 10
//	        stream_timeout 5m
//	    }
//	}
func parseRiftGlobalOption(d *caddyfile.Dispenser, _ any) (any, error) {
	app := new(App)

	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "listen":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.Listen = d.Val()
			case "dev":
				app.Dev = true
			case "tls_cert":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.TLSCert = d.Val()
			case "tls_key":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.TLSKey = d.Val()
			case "max_conns_per_ip":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				val, err := strconv.Atoi(d.Val())
				if err != nil {
					return nil, d.Errf("invalid max_conns_per_ip: %v", err)
				}
				app.MaxConnsPerIP = val
			case "max_tunnels_per_conn":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				val, err := strconv.Atoi(d.Val())
				if err != nil {
					return nil, d.Errf("invalid max_tunnels_per_conn: %v", err)
				}
				app.MaxTunnelsPerConn = val
			case "stream_timeout":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.StreamTimeout = d.Val()
			case "token_backend":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.TokenBackend = d.Val()
			case "token_file":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.TokenFile = d.Val()
			case "default_token_ttl":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.DefaultTokenTTL = d.Val()
			case "max_total_conns":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				val, err := strconv.Atoi(d.Val())
				if err != nil {
					return nil, d.Errf("invalid max_total_conns: %v", err)
				}
				app.MaxTotalConns = val
			case "max_visitors":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				val, err := strconv.Atoi(d.Val())
				if err != nil {
					return nil, d.Errf("invalid max_visitors: %v", err)
				}
				app.MaxVisitors = val
			case "drain_timeout":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				app.DrainTimeout = d.Val()
			case "tcp_tunnel":
				if !d.NextArg() {
					return nil, d.ArgErr()
				}
				name := d.Val()
				if !d.NextArg() {
					return nil, d.Errf("tcp_tunnel requires name and port: tcp_tunnel <name> <port> [bind]")
				}
				port, err := strconv.Atoi(d.Val())
				if err != nil {
					return nil, d.Errf("invalid tcp_tunnel port: %v", err)
				}
				if port < 1 || port > 65535 {
					return nil, d.Errf("tcp_tunnel port must be 1-65535, got %d", port)
				}
				tc := TCPTunnelConfig{Name: name, Port: port}
				if d.NextArg() {
					tc.Bind = d.Val()
				}
				app.TCPTunnels = append(app.TCPTunnels, tc)
			default:
				return nil, d.Errf("unrecognized rift option: %s", d.Val())
			}
		}
	}

	return httpcaddyfile.App{
		Name:  "rift",
		Value: caddyconfig.JSON(app, nil),
	}, nil
}

// UnmarshalCaddyfile parses the transport rift block inside reverse_proxy:
//
//	transport rift {
//	    tunnel <name>
//	}
func (t *Transport) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "tunnel":
				if !d.NextArg() {
					return d.ArgErr()
				}
				t.Tunnel = d.Val()
			default:
				return d.Errf("unrecognized rift transport option: %s", d.Val())
			}
		}
	}
	if t.Tunnel == "" {
		return fmt.Errorf("tunnel name is required in transport rift block")
	}
	return nil
}
