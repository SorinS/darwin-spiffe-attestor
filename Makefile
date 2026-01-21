BINARY=darwin-pid
VERSION=1.0.0

.PHONY: build build-all test clean fmt lint tidy sha256

build:
	go build -o bin/$(BINARY) .

build-linux:
	GOOS=linux GOARCH=amd64 go build -o bin/$(BINARY)-linux-amd64 .

build-linux-arm64:
	GOOS=linux GOARCH=arm64 go build -o bin/$(BINARY)-linux-arm64 .

build-darwin:
	GOOS=darwin GOARCH=amd64 go build -o bin/$(BINARY)-darwin-amd64 .

build-darwin-arm64:
	GOOS=darwin GOARCH=arm64 go build -o bin/$(BINARY)-darwin-arm64 .

build-all: build-linux build-linux-arm64 build-darwin build-darwin-arm64

test:
	go test -v ./...

test-coverage:
	go test -v -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html

fmt:
	go fmt ./...

lint:
	golangci-lint run

tidy:
	go mod tidy

clean:
	rm -rf bin/
	rm -f coverage.out coverage.html

sha256:
	@shasum -a 256 bin/$(BINARY) | cut -d' ' -f1
