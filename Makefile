# Copyright 2026 Sourojit Banerjee
# SPDX-License-Identifier: Apache-2.0

BINARY := watchman
MODULE := github.com/Sourojitbanerjee/WatchmanAI
GO_TOOLCHAIN ?= go1.26.12
export GOTOOLCHAIN := $(GO_TOOLCHAIN)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.0.0-dev.unknown")
BUILD_DATE ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
GIT_COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo "unknown")
GO_VERSION := $(shell go version | awk '{print $$3}')
CROSS_BUILD_DIR ?= build/cross
PLATFORMS ?= darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64

LDFLAGS := -ldflags "-s -w \
	-X $(MODULE)/internal/cliutil.Version=$(VERSION) \
	-X $(MODULE)/internal/cliutil.BuildDate=$(BUILD_DATE) \
	-X $(MODULE)/internal/cliutil.GitCommit=$(GIT_COMMIT) \
	-X $(MODULE)/internal/cliutil.GoVersion=$(GO_VERSION)"

.PHONY: all build install test test-race test-cover vet staticcheck fmt fmt-check tidy-check source-header-check check-toolchain check-deploy check-drift security-assurance fuzz-smoke release-artifacts verify-release-test verify-repro cross-build clean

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

staticcheck:
	@command -v staticcheck >/dev/null 2>&1 || { echo "staticcheck not found; install with: go install honnef.co/go/tools/cmd/staticcheck@v0.8.2"; exit 1; }
	staticcheck ./...

fmt:
	gofmt -s -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt required:"; echo "$$out"; exit 1; fi
	@echo "gofmt: clean"

tidy-check:
	@go mod tidy -diff

source-header-check:
	@./scripts/check-source-headers.sh
	@./scripts/test-source-headers.sh

check-toolchain:
	@./scripts/check-toolchain-consistency.sh

check-deploy:
	@./scripts/check-deployment-security.sh

check-drift:
	@./scripts/check-security-drift.sh

security-assurance: check-toolchain source-header-check check-deploy check-drift verify-release-test vet test-race

fuzz-smoke:
	@set -e; \
	for pair in \
		"./internal/receipt FuzzReceiptDecodeAndVerify" \
		"./internal/evidence FuzzVerifyBytes" \
		"./internal/evidence/remote FuzzParseRecordsAndCompare" \
		"./internal/config FuzzConfigLoad" \
		"./internal/enforce FuzzAdminAPIDecoding" \
		"./internal/approval FuzzApprovalBindingDigest" \
		"./internal/destination FuzzDestinationParsingAndDomain" \
		"./internal/normalize FuzzNormalizeForDLPAndMatching" \
		"./internal/scanner FuzzScanURLAndResponse" \
		"./internal/scanner FuzzDecodeEncodings" \
		"./internal/scanner FuzzContentEntropy" \
		"./internal/scanner FuzzKeccak256" \
		"./internal/httpstream FuzzSSEReader" \
		"./internal/mcp FuzzInspectMCPAndA2A" \
		"./internal/mcp FuzzMCPListenerInputValidation" \
		"./internal/wsutil FuzzFragmentProcess" \
		"./internal/seedprotect FuzzDetectSeedPhrase" \
		"./internal/media FuzzStripMetadata" \
		"./internal/session FuzzSessionStore" \
		"./internal/network FuzzHostnameValidation" \
		"./internal/network FuzzIPClassification" \
		"./internal/network FuzzDNSAnswerProcessing" \
		"./internal/network FuzzPolicyEvaluation" \
		"./internal/proxy FuzzRedirectDestinationValidation" \
		"./internal/jsonscan FuzzRejectDuplicateKeys" \
		"./internal/mcp/jsonrpc FuzzValidateAndParseJSONRPC" \
		"./internal/mcp/transport FuzzTransportSSEReader" \
		"./internal/protocol FuzzValidateRequestSemantics" \
		"./internal/protocol FuzzValidateResponseSemantics" \
		"./internal/proxy FuzzParseClientHelloSNI" \
		"./internal/responseencoding FuzzDecodeRequestBody" \
		"./internal/wsutil FuzzValidateFrameHeader" ; do \
		set -- $$pair; \
		echo "fuzz: $$2 (10s)"; \
		go test "$$1" -run '^$$' -fuzz "^$$2$$" -fuzztime=10s; \
	done

release-artifacts:
	@./scripts/release-build.sh

verify-release-test:
	@./scripts/test-verify-release.sh

verify-repro:
	@./scripts/check-reproducibility.sh

cross-build:
	@set -eu; \
	rm -rf "$(CROSS_BUILD_DIR)"; \
	for target in $(PLATFORMS); do \
		goos="$${target%/*}"; goarch="$${target#*/}"; bin="watchman"; \
		if [ "$$goos" = "windows" ]; then bin="watchman.exe"; fi; \
		out="$(CROSS_BUILD_DIR)/$${goos}_$${goarch}/$$bin"; \
		mkdir -p "$$(dirname "$$out")"; \
		echo "cross-build: $$goos/$$goarch"; \
		env CGO_ENABLED=0 GOOS="$$goos" GOARCH="$$goarch" GOFLAGS= \
			go build -trimpath -buildvcs=false $(LDFLAGS) -o "$$out" ./cmd/watchman || exit 1; \
	done; \
	echo "cross-build: wrote binaries under $(CROSS_BUILD_DIR)"

clean:
	rm -f $(BINARY) coverage.out coverage.html
	rm -rf dist "$(CROSS_BUILD_DIR)"
