#!/bin/sh
# A throwaway stock OpenWrt router in a VM, for testing install.sh and the
# page without real hardware. POSIX sh; needs qemu (brew install qemu, or
# apt install qemu-system-x86) and curl.
#
#   tools/openwrt-vm.sh fetch      download and verify the OpenWrt x86_64 image
#   tools/openwrt-vm.sh start      boot the VM (fetches first if needed)
#   tools/openwrt-vm.sh install    run deploy/install.sh against the VM
#                                  (extra arguments go to install.sh)
#                                  (it never copies config.local.json; VM_SEED=yes does)
#   tools/openwrt-vm.sh page       fetch the status page through the forward
#   tools/openwrt-vm.sh ssh [cmd]  ssh in as root
#   tools/openwrt-vm.sh status     is it running, and where
#   tools/openwrt-vm.sh stop       power it off (the disk is kept)
#   tools/openwrt-vm.sh reset      stop and throw the disk away (factory state)
#
# Network: the VM has two NICs on qemu user networking.
#   eth0  LAN, in br-lan at OpenWrt's factory 192.168.1.1/24. qemu's side of
#         it is a private 192.168.1.0/24 with the host at 192.168.1.2, and
#         two forwards on 127.0.0.1 reach the router's LAN address:
#           127.0.0.1:$VM_SSH_PORT (2222) -> 192.168.1.1:22
#           127.0.0.1:$VM_WEB_PORT (8088) -> 192.168.1.1:8088
#   eth1  WAN, DHCP from qemu (10.0.2.15), with internet through the host.
# So transmog sees an ordinary router: its LAN on br-lan, an uplink on the
# WAN, and the page reached from the LAN side only.
#
# The page checks the Host header, so a browser on this machine must ask for
# transmog:8088 (or 192.168.1.1:8088), not 127.0.0.1. The page command does
# that with curl. For a browser, start Chrome with
#   --host-resolver-rules="MAP transmog 127.0.0.1"
# and open http://transmog:8088/ (VM_WEB_PORT must then be 8088).
#
# The first start sets the root password to $VM_PASSWORD (default
# "transmog-vm") and adds the WAN interface. This is a throwaway test VM:
# do not reuse that password anywhere, and keep the forwards on 127.0.0.1.
#
# Environment:
#   OPENWRT_DIR       image and VM state (default: dist/openwrt in the repo)
#   OPENWRT_VERSION   release to fetch (default 25.12.5)
#   VM_SSH_PORT       host port for ssh (default 2222)
#   VM_WEB_PORT       host port for the page (default 8088)
#   VM_PASSWORD       root password set on first start (default transmog-vm)
#   QEMU              qemu binary (default qemu-system-x86_64)

set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
DIR=${OPENWRT_DIR:-$repo/dist/openwrt}
VERSION=${OPENWRT_VERSION:-25.12.5}
SSH_PORT=${VM_SSH_PORT:-2222}
WEB_PORT=${VM_WEB_PORT:-8088}
PASSWORD=${VM_PASSWORD:-transmog-vm}
QEMU=${QEMU:-qemu-system-x86_64}

IMAGE=openwrt-$VERSION-x86-64-generic-squashfs-combined.img
URL=https://downloads.openwrt.org/releases/$VERSION/targets/x86/64

die() {
	echo "openwrt-vm: $*" >&2
	exit 1
}

usage() {
	sed -n '2,/^$/s/^# \{0,1\}//p' "$0"
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

running() {
	[ -f "$DIR/qemu.pid" ] && kill -0 "$(cat "$DIR/qemu.pid")" 2>/dev/null
}

write_ssh_config() {
	cat >"$DIR/ssh_config" <<EOF
# Throwaway OpenWrt VM (tools/openwrt-vm.sh). Its host key changes on every
# reset, so it is kept in a file of its own and not checked.
Host transmog-vm
	HostName 127.0.0.1
	Port $SSH_PORT
	User root
	UserKnownHostsFile $DIR/known_hosts
	StrictHostKeyChecking no
	PubkeyAuthentication no
	PreferredAuthentications password,keyboard-interactive
	LogLevel ERROR
EOF
}

vm_ssh() {
	write_ssh_config
	ssh -F "$DIR/ssh_config" transmog-vm "$@"
}

fetch() {
	mkdir -p "$DIR"
	[ -f "$DIR/$IMAGE" ] && return 0
	command -v curl >/dev/null 2>&1 || die "needs curl"
	echo "fetching OpenWrt $VERSION (x86_64, squashfs) from downloads.openwrt.org"
	curl -fsSL -o "$DIR/sha256sums" "$URL/sha256sums" || die "cannot download $URL/sha256sums"
	curl -fSL --progress-bar -o "$DIR/$IMAGE.gz" "$URL/$IMAGE.gz" || die "cannot download $URL/$IMAGE.gz"
	want=$(awk -v f="*$IMAGE.gz" '$2 == f {print $1}' "$DIR/sha256sums")
	[ -n "$want" ] || die "$IMAGE.gz is not listed in sha256sums"
	have=$(sha256 "$DIR/$IMAGE.gz")
	if [ "$have" != "$want" ]; then
		rm -f "$DIR/$IMAGE.gz"
		die "checksum mismatch for $IMAGE.gz (got $have, want $want); deleted it"
	fi
	echo "sha256 ok: $have"
	# OpenWrt images carry a signature after the gzip data: gzip warns about
	# trailing garbage (exit 2) but the image is complete.
	rc=0
	gzip -dc "$DIR/$IMAGE.gz" >"$DIR/$IMAGE.tmp" 2>/dev/null || rc=$?
	if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
		rm -f "$DIR/$IMAGE.tmp"
		die "cannot decompress $IMAGE.gz"
	fi
	mv "$DIR/$IMAGE.tmp" "$DIR/$IMAGE"
}

accel() {
	list=$("$QEMU" -accel help 2>/dev/null || true)
	if [ "$(uname -m)" = x86_64 ] && echo "$list" | grep -qx hvf; then
		echo hvf
	elif [ -w /dev/kvm ] && echo "$list" | grep -qx kvm; then
		echo kvm
	else
		echo tcg
	fi
}

# Waits until dropbear answers on the forward.
wait_ssh() {
	i=0
	until ssh-keyscan -T 3 -p "$SSH_PORT" 127.0.0.1 2>/dev/null | grep -q .; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || die "no ssh after 3 minutes; see $DIR/console.log"
		sleep 3
	done
}

# First boot: factory OpenWrt has no root password, which dropbear accepts,
# and on x86 no WAN interface. Set both, once.
provision() {
	[ -f "$DIR/provisioned" ] && return 0
	case $PASSWORD in *"'"* | '') die "VM_PASSWORD must be non-empty without single quotes" ;; esac
	echo "first boot: setting the root password and the WAN interface"
	write_ssh_config
	ssh -F "$DIR/ssh_config" -o BatchMode=yes -o PreferredAuthentications=none,password transmog-vm \
		"sh -s -- '$PASSWORD'" <<'EOF' || die "could not provision the VM (was its password already set? try reset)"
set -eu
if ! uci -q get network.wan >/dev/null; then
	uci set network.wan=interface
	uci set network.wan.device=eth1
	uci set network.wan.proto=dhcp
	uci set network.wan6=interface
	uci set network.wan6.device=eth1
	uci set network.wan6.proto=dhcpv6
	uci commit network
fi
printf '%s\n%s\n' "$1" "$1" | passwd root >/dev/null 2>&1
/etc/init.d/network reload
EOF
	touch "$DIR/provisioned"
}

start() {
	command -v "$QEMU" >/dev/null 2>&1 || die "needs $QEMU (brew install qemu, or apt install qemu-system-x86)"
	if running; then
		echo "already running (pid $(cat "$DIR/qemu.pid"))"
		return 0
	fi
	fetch
	if [ ! -f "$DIR/disk.qcow2" ]; then
		# A copy-on-write disk over the pristine image: reset just deletes it.
		qemu-img create -q -f qcow2 -b "$DIR/$IMAGE" -F raw "$DIR/disk.qcow2"
		rm -f "$DIR/provisioned" "$DIR/known_hosts"
	fi
	a=$(accel)
	echo "booting OpenWrt $VERSION ($a; under tcg this takes about a minute)"
	"$QEMU" -M pc -accel "$a" -smp 2 -m 256 \
		-display none -daemonize -pidfile "$DIR/qemu.pid" -serial "file:$DIR/console.log" \
		-drive "file=$DIR/disk.qcow2,format=qcow2,if=virtio" \
		-netdev "user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,hostfwd=tcp:127.0.0.1:$SSH_PORT-192.168.1.1:22,hostfwd=tcp:127.0.0.1:$WEB_PORT-192.168.1.1:8088" \
		-device e1000,netdev=lan \
		-netdev user,id=wan -device e1000,netdev=wan
	wait_ssh
	provision
	echo "up: ssh with tools/openwrt-vm.sh ssh (password: $PASSWORD)"
}

stop() {
	if running; then
		pid=$(cat "$DIR/qemu.pid")
		kill "$pid"
		i=0
		while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 10 ]; do
			sleep 1
			i=$((i + 1))
		done
		echo "stopped"
	else
		echo "not running"
	fi
	rm -f "$DIR/qemu.pid"
}

page() {
	running || die "not running"
	out=$(curl -s --max-time 10 -H "Host: transmog:8088" -w '\nHTTP %{http_code}' "http://127.0.0.1:$WEB_PORT/" || true)
	echo "$out" | grep -o '<title>[^<]*' | head -n 1 || true
	echo "$out" | tail -n 1
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
fetch) fetch && echo "image: $DIR/$IMAGE" ;;
start) start ;;
stop) stop ;;
reset)
	stop
	rm -f "$DIR/disk.qcow2" "$DIR/provisioned" "$DIR/known_hosts" "$DIR/console.log"
	echo "reset: the next start boots a factory-fresh router"
	;;
ssh)
	running || die "not running; start it first"
	vm_ssh "$@"
	;;
install)
	running || die "not running; start it first"
	write_ssh_config
	# A test router starts unconfigured: never seed it with this checkout's
	# config.local.json (your real values). VM_SEED=yes opts back in.
	SEED=${VM_SEED:-no} SSH_OPTS="-F $DIR/ssh_config" sh "${VM_INSTALL:-$repo/deploy/install.sh}" "$@" transmog-vm
	;;
page) page ;;
status)
	if running; then
		echo "running (pid $(cat "$DIR/qemu.pid")): ssh 127.0.0.1:$SSH_PORT, page 127.0.0.1:$WEB_PORT (Host: transmog:8088)"
	else
		echo "not running"
	fi
	;;
-h | --help | help | '') usage ;;
*) die "unknown command $cmd (see --help)" ;;
esac
