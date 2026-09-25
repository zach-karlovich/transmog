# transmog build targets. Compatible with GNU make 3.81 (macOS) and POSIX sh.

BINARY  := transmog
PKG     := ./cmd/transmog
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Static, reproducible, stripped builds. -mod=readonly refuses to touch
# go.mod/go.sum, so a build can never pull in an unpinned dependency.
GOFLAGS_BUILD := -trimpath -mod=readonly
LDFLAGS       := -s -w -X main.version=$(VERSION)
GOBUILD       := CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -ldflags "$(LDFLAGS)"

BERYL ?= root@192.168.8.1

.PHONY: build build-linux-amd64 build-beryl deploy-beryl uninstall-beryl release demo demo-gif test vet clean

build:
	$(GOBUILD) -o bin/$(BINARY) $(PKG)

build-linux-amd64:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o dist/$(BINARY)-linux-amd64 $(PKG)

# GL.iNet Beryl AX (GL-MT3000): linux/arm64.
build-beryl:
	GOOS=linux GOARCH=arm64 $(GOBUILD) -o dist/$(BINARY)-linux-arm64 $(PKG)

# Install or update on the Beryl: binary, config, procd service, WAN hotplug.
deploy-beryl: build-beryl
	BERYL=$(BERYL) sh deploy/install.sh

# Remove it from the router (keeps /etc/transmog: config and journal).
uninstall-beryl:
	sh deploy/install.sh --uninstall $(BERYL)

# Release archives for GL.iNet arm64 routers (and amd64 for testing), each
# with the binary, install.sh at the top, the deploy scripts, the example
# config and the docs; plus SHA256SUMS. Install from an unpacked archive:
#   sh install.sh root@192.168.8.1
release: test
	rm -rf dist/release && mkdir -p dist/release
	for arch in arm64 amd64; do \
		name=$(BINARY)-$(VERSION)-linux-$$arch; dir=dist/release/$$name; \
		mkdir -p $$dir/deploy && \
		GOOS=linux GOARCH=$$arch $(GOBUILD) -o $$dir/$(BINARY) $(PKG) && \
		cp deploy/install.sh $$dir/ && \
		cp deploy/transmog.init deploy/transmog.hotplug deploy/transmog.switch deploy/transmog.nginx $$dir/deploy/ && \
		cp -R docs $$dir/ && cp config.local.json.example README.md CHANGELOG.md LICENSE $$dir/ && \
		COPYFILE_DISABLE=1 tar -C dist/release -czf dist/release/$$name.tar.gz $$name && \
		rm -rf $$dir || exit 1; \
	done
	cd dist/release && { sha256sum *.tar.gz 2>/dev/null || shasum -a 256 *.tar.gz; } >SHA256SUMS
	@ls -l dist/release

# Serve the status page from this machine on http://127.0.0.1:8088/.
# The status page with made-up data, on http://127.0.0.1:8088/.
demo: build
	./bin/$(BINARY) demo

vet:
	go vet ./...
	GOOS=linux GOARCH=arm64 go vet ./...

test: vet
	@unformatted=`gofmt -l .`; if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	go test -race -count=1 -mod=readonly ./...

clean:
	rm -rf bin dist

# The README animation, recorded from `transmog demo` in light and dark.
# Optional tooling: Google Chrome (or CHROME=path), Node 22+ and ffmpeg.
DEMO_ADDR = 127.0.0.1:8095
demo-gif: build
	@./bin/$(BINARY) demo --listen $(DEMO_ADDR) >/dev/null & pid=$$!; sleep 2; \
	kill -0 $$pid 2>/dev/null || { echo "demo did not start: is $(DEMO_ADDR) taken (an old demo still running)?"; exit 1; }; \
	for m in light dark; do \
		node tools/record-demo.mjs dist/frames-$$m 1040 800 $$m http://$(DEMO_ADDR)/ \
			'[[900, "document.getElementById(\"run\").click()"]]' 6500 && \
		(cd dist/frames-$$m && ffmpeg -loglevel error -y -f concat -safe 0 -i list.txt \
			-vf "fps=20,split[a][b];[a]palettegen=max_colors=48:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" \
			-loop 0 ../../docs/images/run-$$m.gif) || { kill $$pid; exit 1; }; \
	done; kill $$pid; rm -rf dist/frames-light dist/frames-dark; ls -l docs/images/run-*.gif
