.PHONY: vet test cover fmt build

vet:
	go vet ./...

test:
	go test -race -v ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

fmt:
	gofmt -s -w .

build:
	go build ./...
