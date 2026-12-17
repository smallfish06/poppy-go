.PHONY: fmt vet fix-check test cover lint build check

fmt:
	gofmt -s -w .

vet:
	go vet ./...

fix-check:
	@diff="$$(go fix -diff ./...)"; if [ -n "$$diff" ]; then echo "$$diff"; exit 1; fi

test:
	go test -race -count=1 ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run --timeout=5m

build:
	go build ./...

check: vet fix-check test lint
