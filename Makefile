GOROOT ?= /usr/local/go
export GOROOT
export PATH := $(GOROOT)/bin:$(PATH)

.PHONY: build test lint bench clean fmt vet

build:
	go build ./...

test:
	go test -race -coverprofile=cover.out ./...

bench:
	go test -bench=. -benchmem ./...

lint:
	golangci-lint run ./...

fmt:
	gofmt -s -w .

vet:
	go vet ./...

clean:
	rm -f cover.out
	go clean ./...

tidy:
	go mod tidy

proto:
	@echo "TODO: protoc generation"

all: fmt vet lint test build
