FROM caddy:2-builder AS builder

COPY . /src/caddy-rift
RUN xcaddy build \
    --with github.com/venkatkrishna07/caddy-rift=/src/caddy-rift

FROM caddy:2

COPY --from=builder /usr/bin/caddy /usr/bin/caddy

EXPOSE 443 443/udp 4443/udp 2019
