.PHONY: build build-xcaddy test vet tidy lint clean docker

BINARY  := caddy-rift
MODULE  := github.com/venkatkrishna07/caddy-rift

build:
	go build -o $(BINARY) ./cmd/caddy-rift/

build-xcaddy:
	xcaddy build --with $(MODULE)=./

test:
	CGO_ENABLED=1 go test ./... -timeout 120s -race

vet:
	go vet ./...

tidy:
	go mod tidy

lint: vet
	@which staticcheck >/dev/null 2>&1 \
		&& staticcheck ./... \
		|| echo "staticcheck not installed — run: go install honnef.co/go/tools/cmd/staticcheck@latest"

clean:
	rm -f $(BINARY) caddy

docker:
	docker build -t caddy-rift .
