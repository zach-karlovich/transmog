# transmog build targets. Compatible with GNU make 3.81 (macOS) and POSIX sh.

BINARY  := transmog
PKG     := ./cmd/transmog
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# nethttpomithttp2 leaves HTTP/2 out of net/http: nothing here uses it (the
# page and every probe speak HTTP/1.1) and it is about 600 KB of the
# binary. vet and the tests use the same tag, so what is tested is what ships.
TAGS := nethttpomithttp2

# The compiler go.mod names in its toolchain line. Every target here builds
# with exactly that one, so a build on a laptop and a build in CI are the
# same build: a Go that is older or newer fetches it the first time. To use
# the installed Go instead (offline, say): GOTOOLCHAIN=local make ...
# `make check-go` fails when the two differ, and a release needs it to pass.
GO_PIN := $(shell awk '$$1 == "toolchain" { print $$2 }' go.mod 2>/dev/null)
ifneq ($(GO_PIN),)
GOTOOLCHAIN ?= $(GO_PIN)
export GOTOOLCHAIN
endif

# Static, reproducible, stripped builds. -mod=readonly refuses to touch
# go.mod/go.sum, so a build can never pull in an unpinned dependency.
GOFLAGS_BUILD := -trimpath -mod=readonly -tags $(TAGS)
LDFLAGS       := -s -w -X main.version=$(VERSION)
GOBUILD       := CGO_ENABLED=0 go build $(GOFLAGS_BUILD) -ldflags "$(LDFLAGS)"

# The router to install on (any ssh destination), and the router CPUs to
# build for. install.sh picks the binary that matches the router.
#   arm64   GL.iNet MT3000, MT6000 and other recent routers
#   armv7   32-bit ARM (ipq40xx, mvebu)
#   mipsle  MediaTek ramips (MT7621, MT7628)
#   mips    Atheros/Qualcomm ath79
#   amd64   x86 routers and the OpenWrt test VM
ROUTER       ?= root@192.168.8.1
ifdef BERYL
ROUTER := $(BERYL)
endif
ROUTER_ARCHS := arm64 armv7 mipsle mips amd64
ARCHS        ?= $(ROUTER_ARCHS)
OUT          ?= dist
INSTALL_FLAGS ?=

# A router binary over this size (10 MiB) fails `make size`, which the
# release and every CI run call: router flash is small.
MAX_BYTES := 10485760

# The computers transmog must keep compiling for, besides the routers:
# macOS and Windows, both CPUs. A Linux PC runs the router builds.
COMPUTERS := darwin/arm64 darwin/amd64 windows/amd64 windows/arm64

.PHONY: build build-router build-linux-amd64 build-computer size check-go deploy uninstall release demo demo-gif \
	test vet lint shellcheck clean build-beryl deploy-beryl uninstall-beryl

build:
	$(GOBUILD) -o bin/$(BINARY) $(PKG)

# Router binaries in $(OUT)/transmog-linux-<arch>. One arch: ARCHS=arm64.
build-router:
	@mkdir -p $(OUT)
	@for a in $(ARCHS); do \
		case $$a in \
		arm64 | amd64) goenv="GOARCH=$$a" ;; \
		armv7) goenv="GOARCH=arm GOARM=7" ;; \
		mipsle | mips) goenv="GOARCH=$$a GOMIPS=softfloat" ;; \
		*) echo "build-router: unknown arch $$a (known: $(ROUTER_ARCHS))"; exit 1 ;; \
		esac; \
		echo "linux/$$a: $$goenv"; \
		env GOOS=linux $$goenv $(GOBUILD) -o $(OUT)/$(BINARY)-linux-$$a $(PKG) || exit 1; \
	done

build-linux-amd64:
	@$(MAKE) --no-print-directory build-router ARCHS=amd64

# Proof that the macOS and Windows builds compile. Nothing is kept: the
# binary for this machine is `make build`.
build-computer:
	@for t in $(COMPUTERS); do \
		echo "$$t"; \
		env GOOS=$${t%/*} GOARCH=$${t#*/} $(GOBUILD) -o /dev/null $(PKG) || exit 1; \
	done

# The size of each router binary that is in $(SIZE_DIR) now, and a failure
# when one is over MAX_BYTES. It builds nothing: run build-router first
# (which puts them in $(OUT)), or it measures what an older build left.
SIZE_DIR ?= $(OUT)
size:
	@found=0; for f in $(SIZE_DIR)/$(BINARY)-linux-*; do \
		[ -f "$$f" ] || continue; found=1; \
		size=`wc -c <"$$f" | tr -d ' '`; \
		if [ $$size -gt $(MAX_BYTES) ]; then \
			echo "  `basename $$f`  $$((size / 1024)) KB is over 10 MiB; router flash is small"; exit 1; \
		fi; \
		echo "  `basename $$f`  $$((size / 1024)) KB, $$(( ($(MAX_BYTES) - size) / 1024 )) KB under the cap"; \
	done; \
	if [ $$found = 0 ]; then echo "size: no router binaries in $(SIZE_DIR); run make build-router first"; exit 1; fi

# Fails unless the compiler in use is the one go.mod names. A release can
# only be rebuilt byte for byte with the same compiler.
check-go:
	@have=`go env GOVERSION`; \
	echo "go.mod names $(GO_PIN); building with $$have"; \
	if [ -z "$(GO_PIN)" ] || [ "$$have" != "$(GO_PIN)" ]; then \
		echo "check-go: not the compiler go.mod names (is GOTOOLCHAIN set to something else?)"; exit 1; \
	fi

# Install or update on a router: binary, procd service, WAN hotplug, and on
# GL.iNet the side switch and http://transmog/. Keeps the router's config,
# unless you pass CONFIG=file yourself (on this command line or in your
# environment): install.sh then replaces it and keeps a .bak. Nothing in
# this Makefile sets CONFIG.
#   make deploy ROUTER=root@192.168.8.1 ARCHS=arm64 INSTALL_FLAGS=--setup
deploy: build-router
	sh deploy/install.sh $(INSTALL_FLAGS) $(ROUTER)

# Remove it from the router (keeps /etc/transmog: config and journal).
uninstall:
	sh deploy/install.sh --uninstall $(ROUTER)

# Old names, from when only the Beryl AX was supported.
build-beryl:
	@$(MAKE) --no-print-directory build-router ARCHS=arm64
deploy-beryl: deploy
uninstall-beryl: uninstall

# One archive for every router, so the install is the same everywhere. Its
# name has no version, so the latest release always has the same URL:
#   curl -fsSL https://github.com/<owner>/transmog/releases/latest/download/transmog.tar.gz | tar xz
#   sh transmog/install.sh
# It holds install.sh at the top, bin/transmog-linux-<arch> for each router
# CPU (install.sh copies only the one the router needs), the deploy scripts,
# the example config, the docs and a VERSION file. Plus SHA256SUMS.
release: check-go test shellcheck
	rm -rf dist/release
	@noxattrs=; if tar --no-xattrs -cf - Makefile >/dev/null 2>&1; then noxattrs=--no-xattrs; fi; \
	name=$(BINARY); dir=dist/release/$$name; \
	mkdir -p $$dir/bin $$dir/deploy && \
	echo $(VERSION) >$$dir/VERSION && \
	$(MAKE) --no-print-directory build-router ARCHS="$(ROUTER_ARCHS)" OUT=$$dir/bin && \
	cp deploy/install.sh $$dir/ && \
	cp deploy/transmog.init deploy/transmog.hotplug deploy/transmog.switch deploy/transmog.nginx $$dir/deploy/ && \
	cp -R docs $$dir/ && cp config.local.json.example README.md CHANGELOG.md LICENSE $$dir/ && \
	echo "binaries:" && \
	$(MAKE) --no-print-directory size SIZE_DIR=$$dir/bin && \
	COPYFILE_DISABLE=1 tar $$noxattrs -C dist/release -czf dist/release/$$name.tar.gz $$name && \
	rm -rf $$dir
	cd dist/release && { sha256sum *.tar.gz 2>/dev/null || shasum -a 256 *.tar.gz; } >SHA256SUMS
	@ls -l dist/release

# The status page with made-up data, on http://127.0.0.1:8088/.
demo: build
	./bin/$(BINARY) demo

vet:
	go vet -tags $(TAGS) ./...
	GOOS=linux GOARCH=arm64 go vet -tags $(TAGS) ./...
	GOOS=linux GOARCH=mips go vet -tags $(TAGS) ./...
	GOOS=windows GOARCH=amd64 go vet -tags $(TAGS) ./...

# Style rules from CONTRIBUTING.md, checked byte by byte so BSD and GNU grep
# agree: no em dash (U+2014) or emoji anywhere in the sources, docs and
# scripts, and no en dash (U+2013) in prose. The en dash is the page's "no
# value" and skip mark, allowed at the start of a string: quoted alone, or
# followed by a space.
LINT_FIND = find . \( -path ./.git -o -path ./.claude -o -path ./dist -o -path ./bin -o -path ./runs -o -name node_modules \) -prune -o -type f
lint:
	@em=`printf '\342\200\224'`; en=`printf '\342\200\223'`; \
	emoji=`printf '\360\237'`; vs16=`printf '\357\270\217'`; \
	check=`printf '\342\234\205'`; cross=`printf '\342\235\214'`; sparkles=`printf '\342\234\250'`; \
	files=`$(LINT_FIND) \( -name '*.md' -o -name '*.go' -o -name '*.sh' -o -name '*.yml' -o -name '*.mjs' -o -name Makefile \
		-o -path './internal/web/*' -o -path './deploy/*' -o -path './.github/*' \) \
		! -name '*.png' ! -name '*.gif' ! -name '*.ico' -print`; \
	prose=`$(LINT_FIND) \( -name '*.md' -o -name '*.go' -o -path './internal/web/*.js' \) -print`; \
	bad=0; \
	if LC_ALL=C grep -nF -e "$$em" -e "$$emoji" -e "$$vs16" -e "$$check" -e "$$cross" -e "$$sparkles" $$files; then \
		echo "lint: em dash (U+2014) or emoji above; use a colon, comma, parentheses or a new sentence"; bad=1; \
	fi; \
	hits=`LC_ALL=C grep -nF -e "$$en" $$prose | LC_ALL=C sed -e "s/\"$$en\"//g" -e "s/\"$$en //g" | LC_ALL=C grep -F -e "$$en"`; \
	if [ -n "$$hits" ]; then \
		echo "$$hits"; echo "lint: en dash (U+2013) above; it is only allowed as the \"no value\" mark at the start of a string"; bad=1; \
	fi; \
	exit $$bad

# Shell scripts are POSIX sh. Skipped, with a note, without shellcheck.
SHELL_SCRIPTS = deploy/install.sh deploy/transmog.init deploy/transmog.hotplug deploy/transmog.switch tools/openwrt-vm.sh
shellcheck:
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck --shell=sh $(SHELL_SCRIPTS) && echo "shellcheck: clean"; \
	else \
		echo "shellcheck: not installed, skipped (brew install shellcheck, or apt install shellcheck)"; \
	fi

test: vet lint
	@unformatted=`gofmt -l .`; if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi
	go test -race -count=1 -mod=readonly -tags $(TAGS) ./...

clean:
	rm -rf bin dist

# The README animation, recorded from `transmog demo` in light and dark.
# Optional tooling: Google Chrome (or CHROME=path), Node 22+ and ffmpeg.
DEMO_ADDR = 127.0.0.1:8095
demo-gif: build
	@./bin/$(BINARY) demo --listen $(DEMO_ADDR) >/dev/null & pid=$$!; sleep 2; \
	kill -0 $$pid 2>/dev/null || { echo "demo did not start: is $(DEMO_ADDR) taken (an old demo still running)?"; exit 1; }; \
	for m in light dark; do \
		node tools/record-demo.mjs dist/frames-$$m 1040 800 $$m http://$(DEMO_ADDR)/ && \
		(cd dist/frames-$$m && ffmpeg -loglevel error -y -f concat -safe 0 -i list.txt \
			-vf "fps=20,split[a][b];[a]palettegen=max_colors=48:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" \
			-loop 0 ../../docs/images/run-$$m.gif) || { kill $$pid; exit 1; }; \
	done; kill $$pid; rm -rf dist/frames-light dist/frames-dark; ls -l docs/images/run-*.gif
