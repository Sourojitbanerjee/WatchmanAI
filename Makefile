# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0

BINARY := watchman
MODULE := github.com/Sourojitbanerjee/WatchmanAI
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.0.0-dev.unknown")
BUILD_DATE := $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
GO_VERSION := $(shell go version | awk '{print $$3}')

LDFLAGS := -ldflags "-s -w \
	-X $(MODULE)/internal/cliutil.Version=$(VERSION) \
	-X $(MODULE)/internal/cliutil.BuildDate=$(BUILD_DATE) \
	-X $(MODULE)/internal/cliutil.GitCommit=$(GIT_COMMIT) \
	-X $(MODULE)/internal/cliutil.GoVersion=$(GO_VERSION)"

.PHONY: all build install test test-race test-cover vet fmt tidy-check source-header-check clean

all: build

build:
	go build -trimpath $(LDFLAGS) -o $(BINARY) ./cmd/watchman

install:
	go install -trimpath $(LDFLAGS) ./cmd/watchman

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

test-cover:
	go test -count=1 -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

vet:
	go vet ./...

fmt:
	gofmt -s -w .

tidy-check:
	@go mod tidy -diff

source-header-check:
	@./scripts/check-source-headers.sh

clean:
	rm -f $(BINARY) coverage.out coverage.html
