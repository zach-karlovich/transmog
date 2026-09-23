# transmog build targets. Compatible with GNU make 3.81 (macOS) and POSIX sh.

BINARY  := transmog
PKG     := ./cmd/transmog
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Static, reproducible, stripped builds. -mod=readonly refuses to touch
# go.mod/go.sum, so a build can never pull in an unpinned dependency.
GOFLAGS_BUILD := -trimpath -mod=readonly
LDFLAGS       := -s -w -X main.version=$(VERSION)
GOBUILD       := CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -ldflags "$(LDFLAGS)"

.PHONY: build build-linux-amd64 build-beryl test vet clean

build:
	$(GOBUILD) -o bin/$(BINARY) $(PKG)

build-linux-amd64:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o dist/$(BINARY)-linux-amd64 $(PKG)

# GL.iNet Beryl AX (GL-MT3000): linux/arm64.
build-beryl:
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o dist/$(BINARY)-linux-arm64 $(PKG)

vet:
	go vet ./...
	GOOS=linux GOARCH=arm64 go vet ./...

test: vet
	@unformatted=`gofmt -l .`; if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	go test -race -count=1 -mod=readonly ./...

clean:
	rm -rf bin dist
