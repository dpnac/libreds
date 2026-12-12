# LibreDS — common development tasks.
GO ?= go
VERSION ?= dev
TEST_DATABASE_URL ?= postgres://libreds:libreds@127.0.0.1/libreds_test

.PHONY: all web build test test-unit lint check snapshot clean

all: web build

web/node_modules: web/package-lock.json
	npm --prefix web ci
	@touch $@

## web: build the console (embedded by the next go build)
web: web/node_modules
	npm --prefix web run build

## build: compile bin/libreds and bin/libreds-agent
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/libreds ./cmd/libreds
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/libreds-agent ./cmd/libreds-agent

## test: unit and PostgreSQL integration tests
test:
	LIBREDS_TEST_DATABASE_URL=$(TEST_DATABASE_URL) $(GO) test -race ./...

## test-unit: tests that need no database
test-unit:
	$(GO) test ./...

lint:
	golangci-lint run ./...

## check: type-check the console
check: web/node_modules
	npm --prefix web run check

## snapshot: local packages in dist/ (needs goreleaser)
snapshot:
	goreleaser release --snapshot --clean

clean:
	rm -rf bin dist
