.PHONY: build check test

build:
	go build -trimpath -o bin/c6s-relay ./cmd/c6s-relay

test:
	go test -count=1 ./...

check:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test -count=1 ./...
	go build -trimpath -o /dev/null ./cmd/c6s-relay
	sh scripts/check-licenses.sh
