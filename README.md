<div align="center">

# caddy-rift

Expose private apps through your existing Caddy. No extra process, no vendor in the request path.

[![Go Version](https://img.shields.io/badge/go-1.24+-00ADD8?logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

</div>

caddy-rift is a Caddy plugin built on [rift](https://github.com/venkatkrishna07/rift). The rift client runs on your private network and dials out to Caddy over QUIC. Caddy routes public traffic to it like any other upstream — your domain, your TLS certs, your middleware, your logs.


```
Internet ──HTTPS──> Caddy :443 ──> QUIC stream ──> rift client ──> localhost:3000
                    your domain                      private net     your app
```

Status: Beta. Works for homelab and small-team production. Single Caddy instance for now; no HA yet.

## The problem

You run Caddy at the edge. You have private apps — internal dashboards, dev services, a homelab on a residential ISP, a VM inside a VPC with no public ingress — and you want to expose some of them through the Caddy you already run.

Today every option has a catch:

- **Open an inbound firewall rule** from the edge to the private network. Security review, network-boundary changes, and it doesn't work at all when the app sits behind NAT or an ISP that blocks inbound traffic.
- **Put a vendor in the path.** Cloudflare Tunnel, ngrok, Tailscale Funnel all work well, but every request to your private app now flows through someone else's network. Non-starter for regulated data or anyone avoiding more vendor dependencies.
- **Run a separate tunnel server.** [inlets](https://inlets.dev), [frp](https://github.com/fatedier/frp), and similar tools solve the architecture but add a second process next to Caddy, with its own config, TLS, auth, and observability — duplicating things you already have in Caddy.

Caddy-rift covers the gap. A client on the private side opens a QUIC connection out to your Caddy, and the rift transport makes that connection look like a normal upstream to reverse_proxy. Same TLS, same logs, same middleware — it's just another backend as far as the rest of Caddy is concerned.

## How it works

```
              Public Internet
                    |
                    v
         +--------------------+
         |   Caddy :443       |   TLS, routing, middleware
         |   reverse_proxy    |
         +--------+-----------+
                  |
                  v
         +--------------------+
         |  caddy-rift plugin |   QUIC listener :4443
         |  tunnel registry   |   token store
         +--------+-----------+
                  |
                  | QUIC connection (TLS 1.3, multiplexed streams)
                  v
         +--------------------+
         |   rift client      |   runs on private network
         |   localhost:3000   |   dials out — no inbound ports
         +--------------------+
```

Two listeners in one process. `:443` takes public HTTPS. `:4443` accepts rift client connections. The client dials out, so the private side never needs an inbound rule. When a visitor hits `:443`, Caddy matches the site, hands the request to the rift transport, and the transport opens a new QUIC stream on whichever client has claimed that tunnel.

## Quickstart

**1. Build Caddy with the plugin**

```bash
xcaddy build --with github.com/venkatkrishna07/caddy-rift
```

**2. Caddyfile**

```caddyfile
{
    rift {
        listen :4443
        dev
    }
}

myapp.example.com {
    reverse_proxy {
        transport rift {
            tunnel myapp
        }
    }
}
```

**3. Run the [rift client](https://github.com/venkatkrishna07/rift) on the private box**

```bash
rift client --server your-server:4443 --insecure --expose 3000:http:myapp
```

That's it. `https://myapp.example.com` now serves whatever is on `localhost:3000` on the client machine.

`dev` mode uses a self-signed TLS cert for the QUIC listener and accepts any token.

## HTTP tunnels

Any Caddy site block can route to a tunnel. Subdomains, paths, any matcher works:

```caddyfile
# Subdomain
dashboard.example.com {
    reverse_proxy {
        transport rift { tunnel dashboard }
    }
}

# Path on a shared domain
example.com {
    handle /app/* {
        uri strip_prefix /app
        reverse_proxy {
            transport rift { tunnel myapp }
        }
    }
}
```

Traffic goes through Caddy's `reverse_proxy`, so access logs, rate limiting, auth middleware, and everything else apply as normal.

## TCP tunnels

Databases, caches, SSH, anything TCP. Declare the exposed port in the rift block, then claim the tunnel from the client:

```caddyfile
{
    rift {
        listen :4443
        token_file /etc/caddy/rift-tokens.json
        tcp_tunnel postgres 15432
        tcp_tunnel redis 16379
    }
}
```

```bash
rift client --server your-server:4443 --token rift_xxx \
    --expose 5432:tcp:postgres \
    --expose 6379:tcp:redis
```

`your-server:15432` reaches the client's Postgres. `your-server:16379` reaches Redis. Raw TCP — no visitor auth at the tunnel layer, use your app's auth or a firewall rule.

## Tokens and ACLs

Managed through Caddy's admin API (loopback-only by default, same as the rest of Caddy admin):

```bash
# Issue a token restricted to specific tunnels
curl localhost:2019/rift/tokens \
    -X POST -H "Content-Type: application/json" \
    -d '{"name": "team-a", "allowed_tunnels": ["team-a-*"], "ttl": "720h"}'

# List (secrets never returned)
curl localhost:2019/rift/tokens

# Revoke — kills active sessions
curl localhost:2019/rift/tokens?name=team-a -X DELETE
```

ACLs are globs. A token with `["team-a-*"]` can claim `team-a-dashboard` and `team-a-api` but not `team-b-anything`. An empty ACL denies everything; tokens need explicit allowed tunnels.

## Monitoring

Prometheus metrics land at Caddy's metrics endpoint:

```
rift_tunnels_declared
rift_tunnels_claimed
rift_clients_connected
rift_requests_total{tunnel, status}
rift_request_duration_seconds{tunnel}
rift_streams_active{tunnel}
rift_token_auth_failures_total
```

Live state for debugging:

```bash
curl localhost:2019/rift/status | jq
```

Returns declared tunnels, which clients have claimed them, last-request timestamps, error counters. First thing to check when a tunnel returns 503.


## Configuration reference

```caddyfile
{
    rift {
        listen :4443

        # Dev mode: self-signed TLS, any token accepted
        dev

        # Production TLS
        tls_cert /etc/caddy/rift-cert.pem
        tls_key  /etc/caddy/rift-key.pem

        # Token storage
        token_backend bolt        # json (default) or bolt
        token_file /var/lib/rift/tokens.db
        default_token_ttl 720h

        # Limits
        max_conns_per_ip 5
        max_total_conns 500
        max_tunnels_per_conn 10
        max_visitors 100

        # Timeouts
        stream_timeout 5m
        drain_timeout 10s

        # TCP tunnels (port range is reserved at startup)
        tcp_tunnel postgres 15432
        tcp_tunnel redis 16379
    }
}
```

Transport inside `reverse_proxy`:

```caddyfile
reverse_proxy {
    transport rift {
        tunnel <name>
    }
}
```

The `<name>` must match what the client passes in `--expose PORT:PROTO:NAME`. A client can't claim a tunnel that isn't declared in the Caddyfile.

## Security

- Per-IP and global connection limits on the QUIC listener
- Token revocation closes live sessions immediately, doesn't just flag future auth attempts
- ACL globs enforced on every claim, not just first connect
- Admin API stays on Caddy's default loopback-only binding
- Streams tied to visitor requests get cancelled when the visitor disconnects, so slow clients can't pile up zombie streams

## Limitations

- Single Caddy instance. No multi-node HA in v1 — if you run Caddy in an HA pair, a client connects to one instance and only that instance can serve its tunnel. On the roadmap, not here yet.
- Tunnels must be pre-declared in the Caddyfile. Clients can't announce new tunnel names at connect time.
- QUIC runs over UDP/443 (or whichever port you pick). Some restrictive corporate networks block outbound UDP — the client can't connect from inside them. No TCP fallback yet.
- No web UI. CLI and admin API.

## Docker

```bash
docker build -t caddy-rift .
```

## Development

```bash
make build    # xcaddy build
make test     # go test -race
make vet      # go vet
```

## License

MIT