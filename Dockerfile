FROM caddy:2-builder AS builder

RUN xcaddy build \
    --with github.com/venkatkrishna07/caddy-rift

FROM caddy:2

COPY --from=builder /usr/bin/caddy /usr/bin/caddy

EXPOSE 443 443/udp 4443/udp 2019
