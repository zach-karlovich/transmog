# Contributing

Thanks for looking. transmog is small on purpose: one Go binary with no CGO and two dependencies
(`golang.org/x/net`, `golang.org/x/sys`), a status page, and a few POSIX shell scripts for the
router. Bug reports with router details are as welcome as code.

## Build and test

Needs Go and make. macOS's own GNU make 3.81 works. `go.mod` names the compiler (`toolchain`)
and the Makefile builds with exactly that one: a different Go fetches it the first time, and
`GOTOOLCHAIN=local make ...` uses yours instead. `make release` and CI refuse any other.

```sh
make test            # vet (this machine, linux/arm64, windows/amd64), style lint, gofmt, go test -race
make shellcheck      # the shell scripts (skipped, with a note, without shellcheck)
make build           # bin/transmog for this machine
make build-router    # dist/transmog-linux-{arm64,armv7,mipsle,mips,amd64}
make size            # after build-router: fails when a router binary is over 10 MiB
make build-computer  # compiles for macOS and Windows; nothing is kept
make release         # dist/release: one archive for every router, and SHA256SUMS
```

CI runs `make test` on Linux and macOS, the router builds and their size limit, the macOS and
Windows compile, shellcheck and a secret scan.

Two tests pin what the router does, so that work on other platforms cannot change it unnoticed:
`TestCheckListIsPinned` (which checks run, in what order, where, and what a profile skips) and
`TestHeadlinesArePinned` (every headline and its code). When one fails, the change is a decision:
update the pinned list and say so in the CHANGELOG.

## Try it without a router

```sh
make demo          # the page with a made-up router on http://127.0.0.1:8088/
```

Nothing is probed in the demo, so it is safe for screenshots.

## Try it on a stock OpenWrt router (VM)

`tools/openwrt-vm.sh` boots a throwaway OpenWrt x86_64 router under qemu (`brew install qemu`,
or `apt install qemu-system-x86`). The image comes from downloads.openwrt.org and is checked
against its published SHA-256.

```sh
tools/openwrt-vm.sh start                  # first start: download, boot, set a root password
make build-router ARCHS=amd64
tools/openwrt-vm.sh install                # deploy/install.sh against the VM
tools/openwrt-vm.sh page                   # fetch the page through the port forward
tools/openwrt-vm.sh ssh logread -e transmog
tools/openwrt-vm.sh install --uninstall
tools/openwrt-vm.sh reset                  # back to factory state
```

The root password is `transmog-vm` (set `VM_PASSWORD` to change it). The forwards listen on
127.0.0.1 only. Run `tools/openwrt-vm.sh --help` for the network layout.

## Rules that shape the code

These are the ones a change is most likely to touch. [CLAUDE.md](CLAUDE.md) has the full list.

- **Only probe your own gear:** the router and the tailnet. Never scan the network the router joins.
  Probes to home wait until the path is proven to reach home (Plex's identity, or a pinned service).
- **No pass without a positive control.** If the measurement could not prove its own result, the
  check warns.
- **Report, don't block.** Nothing that can cut internet happens silently; the kill switch is opt-in.
- **The page never listens on the WAN.** It binds the LAN address and the tailnet address only.
- **Platform reads are native Go** (`internal/platform`), not parsed `ip` or `route` output. The
  binary runs no other programs. If a future check needs an external tool, a missing one is a skip,
  not a fail.
- **Portable scripts:** POSIX sh (no bash features, no `sed -i`, no GNU-only flags) and GNU make
  3.81. `CGO_ENABLED=0` everywhere.
- **No personal data in commits:** use documentation addresses (203.0.113.x, 198.51.100.x,
  100.64.0.x, 192.168.50.x) and `aa:bb:cc:dd:ee:ff`. Your own values go in `config.local.json`,
  which git ignores.

## Writing style

For docs, comments, UI copy and commit messages:

- Plain words and short sentences, written for someone who has never seen the project.
- No emoji. No em dashes; use a colon, a comma, parentheses or a new sentence. No en dashes in
  prose (the page uses one alone as its "no value" mark). `make test` checks all three.
- Security warnings and error messages say what happened and what to do, nothing more.

## Pull requests

Small and focused, with `make test` green. Say how you verified the change, especially on a real
router (model and firmware). Add a line to the Unreleased section of [CHANGELOG.md](CHANGELOG.md)
for anything a user would notice.
