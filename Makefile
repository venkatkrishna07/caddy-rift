.PHONY: build test vet clean docker

build:
	xcaddy build --with github.com/venkatkrishna07/caddy-rift=./

test:
	CGO_ENABLED=1 go test ./... -race -count=1

vet:
	go vet ./...

clean:
	rm -f caddy

docker:
	docker build -t caddy-rift .
