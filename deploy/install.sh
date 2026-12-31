#!/bin/sh
# Install, update or remove transmog on an OpenWrt router (GL.iNet or stock),
# from a laptop on its LAN. POSIX sh; works from macOS and Linux. Runs from
# an unpacked release (sh install.sh) or from the repository (make deploy).
#
#   sh install.sh [options] [target]
#
#   target         ssh destination (default root@192.168.8.1): user@host,
#                  an alias from ~/.ssh/config, or ssh://root@host:port
#   --setup        after installing, run `transmog setup` on the router to
#                  confirm the discovered values interactively
#   --uninstall    remove transmog (keeps /etc/transmog: config and journal)
#   -h, --help     this text
#
#   CONFIG=file    copy this file to /etc/transmog/config.json, REPLACING the
#                  router's config (the old one is kept as config.json.bak).
#                  Without it, an existing config is never touched.
#   BIN=file       binary to install instead of picking one for the router
#   SSH_OPTS=...   extra ssh options, such as "-F path/to/ssh_config"
#
# One ssh connection is opened and shared (ControlMaster), so a router with
# a password asks for it once.
#
# Config: an install never needs one. Without a config transmog runs with
# defaults, and the checks that need settings say so on the page. A first
# install copies config.local.json when there is one next to this script
# (SEED=no skips that).
#
# The binary is picked from the router's CPU (uname -m and the ELF header of
# /bin/busybox): arm64, armv7, mipsle, mips or amd64. A release holds them
# all in bin/; the repository builds them into dist/ (make build-router).
#
# Files installed, all listed in /etc/sysupgrade.conf so firmware upgrades
# keep them:
#   /usr/bin/transmog  /etc/transmog/  /etc/init.d/transmog
#   /etc/hotplug.d/iface/99-transmog
# and on GL.iNet firmware only:
#   /etc/gl-switch.d/transmog.sh       when the model has a side switch
#   /etc/nginx/conf.d/transmog.conf    when GL's web server (nginx) is there
#
# http://transmog/ opens the page on GL routers: one line in /etc/hosts gives
# the names transmog and transmog.lan the LAN address (AdGuard Home and
# dnsmasq both read it), and a server block in GL's web server forwards only
# those names to :8088. nginx checks its config before reloading; if it
# objects, the block is removed again and the page stays at
# http://<LAN IP>:8088/. On other routers the hosts line still makes
# http://transmog:8088/ work.
#
# The side switch, when the model has one, is pointed at transmog.sh
# (switch-button func "transmog"); GL 4.8's UI cannot select custom scripts.

set -eu

die() {
	echo "install: $*" >&2
	exit 1
}

usage() {
	sed -n '2,/^$/s/^# \{0,1\}//p' "$0"
}

mode=install
setup=no
target=
while [ $# -gt 0 ]; do
	case $1 in
	--uninstall) mode=uninstall ;;
	--setup) setup=yes ;;
	-h | --help)
		usage
		exit 0
		;;
	-*) die "unknown option $1 (see --help)" ;;
	*)
		[ -z "$target" ] || die "one target only (got $target and $1)"
		target=$1
		;;
	esac
	shift
done
DEST=${target:-${ROUTER:-root@192.168.8.1}}

# The repository keeps this script in deploy/; a release keeps it at the top.
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/deploy/transmog.init" ]; then
	ROOT=$here
elif [ -f "$here/transmog.init" ]; then
	ROOT=$(dirname "$here")
else
	die "cannot find deploy/transmog.init next to this script"
fi

# One shared ssh connection: the master authenticates once, every later
# command rides on it. The socket lives in a private temporary directory.
ldir=$(mktemp -d /tmp/transmog-install.XXXXXX) || die "cannot create a temporary directory"
sock=$ldir/ssh
rdir=
cleanup() {
	rc=$?
	if [ -S "$sock" ]; then
		[ -z "$rdir" ] || remote "rm -rf '$rdir'" >/dev/null 2>&1 || true
		# shellcheck disable=SC2086
		ssh ${SSH_OPTS:-} -o ControlPath="$sock" -O exit "$DEST" >/dev/null 2>&1 || true
	fi
	rm -rf "$ldir"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# SSH_OPTS is a list of options: split on purpose.
# shellcheck disable=SC2086
remote() {
	ssh ${SSH_OPTS:-} -o ControlPath="$sock" -o ControlMaster=no "$DEST" "$@"
}
# shellcheck disable=SC2086
remote_tty() {
	ssh ${SSH_OPTS:-} -t -o ControlPath="$sock" -o ControlMaster=no "$DEST" "$@"
}

echo "connecting to $DEST"
# shellcheck disable=SC2086
ssh ${SSH_OPTS:-} -f -N -o ControlMaster=yes -o ControlPath="$sock" "$DEST" ||
	die "cannot connect to $DEST over ssh (is this laptop on the router's LAN, and ssh enabled?)"

# ---------------------------------------------------------------------------
# Remove.

if [ "$mode" = uninstall ]; then
	echo "removing transmog from $DEST (config and journal in /etc/transmog are kept)"
	remote 'sh -s' <<'EOF'
set -u
umask 077
[ -x /etc/init.d/transmog ] && { /etc/init.d/transmog stop; /etc/init.d/transmog disable; } 2>/dev/null
# Remove any kill switch rule so the LAN is never left blocked.
if command -v ip >/dev/null 2>&1; then
	while ip rule del priority 5299 2>/dev/null; do :; done
fi
if [ "$(uci -q get switch-button.@main[0].func 2>/dev/null)" = transmog ]; then
	uci delete switch-button.@main[0].func && uci commit switch-button
fi
rm -f /usr/bin/transmog /usr/bin/transmog.new /etc/init.d/transmog /etc/hotplug.d/iface/99-transmog /etc/gl-switch.d/transmog.sh
rm -f /etc/transmog/switch.last /etc/transmog/switch.last.tmp
if [ -f /etc/nginx/conf.d/transmog.conf ]; then
	rm -f /etc/nginx/conf.d/transmog.conf
	nginx -s reload 2>/dev/null
fi
if grep -q ' # transmog$' /etc/hosts 2>/dev/null; then
	# The file is rewritten in place (it may be a bind mount), so never
	# from an empty copy: that is a failed mktemp or a full /tmp.
	if t=$(mktemp); then
		grep -v ' # transmog$' /etc/hosts >"$t"
		[ -s "$t" ] && cat "$t" >/etc/hosts
		rm -f "$t"
	fi
	[ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq reload 2>/dev/null
fi
if [ -f /etc/sysupgrade.conf ] && t=$(mktemp); then
	grep -vxF -e /usr/bin/transmog -e /etc/init.d/transmog -e /etc/hotplug.d/iface/99-transmog \
		-e /etc/gl-switch.d/transmog.sh -e /etc/nginx/conf.d/transmog.conf /etc/sysupgrade.conf >"$t"
	[ -s "$t" ] && cat "$t" >/etc/sysupgrade.conf
	rm -f "$t"
fi
echo "removed. Any exit node setting was left as it is. To remove the config too: rm -rf /etc/transmog"
EOF
	exit 0
fi

# ---------------------------------------------------------------------------
# Look at the router: its CPU and whether it already has a config.

cat >"$ldir/probe.sh" <<'EOF'
umask 077
# The ELF header of the router's own userland: byte 4 is the class (1: 32
# bit, 2: 64 bit), byte 5 the byte order (1: little endian, 2: big endian).
# uname -m alone says "mips" for both byte orders.
elf=/bin/busybox
[ -f "$elf" ] || elf=/bin/sh
byte() { dd if="$elf" bs=1 skip="$1" count=1 2>/dev/null; }
one=$(printf '\001')
two=$(printf '\002')
class=unknown
case $(byte 4) in "$one") class=32 ;; "$two") class=64 ;; esac
endian=unknown
case $(byte 5) in "$one") endian=little ;; "$two") endian=big ;; esac
configured=no
[ -f /etc/transmog/config.json ] && configured=yes
echo "$(uname -m) $class $endian $configured"
EOF
probe=$(remote 'sh -s' <"$ldir/probe.sh") || die "could not read the router's details"
# shellcheck disable=SC2086 # four words
set -- $probe
machine=${1:-} class=${2:-} endian=${3:-} configured=${4:-no}

case $machine in
aarch64 | arm64 | armv8*)
	if [ "$class" = 32 ]; then arch=armv7; else arch=arm64; fi
	;;
armv7*) arch=armv7 ;;
x86_64 | amd64)
	if [ "$class" = 32 ]; then arch=; else arch=amd64; fi
	;;
mips*)
	if [ "$class" = 64 ]; then
		arch=
	elif [ "$endian" = little ]; then
		arch=mipsle
	elif [ "$endian" = big ]; then
		arch=mips
	else
		arch=
	fi
	;;
*) arch= ;;
esac

if [ -n "${BIN:-}" ]; then
	[ -f "$BIN" ] || die "missing $BIN"
else
	[ -n "$arch" ] || die "no transmog build for this router's CPU ($machine, $class bit, $endian endian). Builds exist for arm64, armv7, mipsle, mips and amd64."
	for d in "$ROOT/bin" "$ROOT/dist"; do
		if [ -f "$d/transmog-linux-$arch" ]; then
			BIN=$d/transmog-linux-$arch
			break
		fi
	done
	if [ -z "${BIN:-}" ]; then
		have=
		for f in "$ROOT"/bin/transmog-linux-* "$ROOT"/dist/transmog-linux-*; do
			[ -f "$f" ] && have="$have ${f##*transmog-linux-}"
		done
		have=${have# }
		die "this router needs transmog-linux-$arch ($machine), which is not here (found: ${have:-none}). In the repository: make build-router ARCHS=$arch"
	fi
fi
echo "router: $machine, installing $(basename "$BIN")"

# Decide about the config before touching the router. An existing config is
# kept unless CONFIG= asks to replace it.
seed=
seedmode=none
if [ -n "${CONFIG:-}" ]; then
	[ -f "$CONFIG" ] || die "missing $CONFIG"
	seed=$CONFIG
	seedmode=replace
	if [ "$configured" = yes ]; then
		echo "config: CONFIG=$CONFIG is set, so it REPLACES the router's config (the old one is kept as /etc/transmog/config.json.bak)"
	else
		echo "config: CONFIG=$CONFIG is set, so it becomes the router's config"
	fi
elif [ "$configured" = no ] && [ "${SEED:-yes}" != no ] && [ -f "$ROOT/config.local.json" ]; then
	seed=$ROOT/config.local.json
	seedmode=first
fi

# ---------------------------------------------------------------------------
# Copy the files into a private temporary directory on the router.

echo "copying"
rdir=$(remote 'umask 077 && mktemp -d /tmp/transmog-install.XXXXXX') || die "cannot create a temporary directory on the router"
case $rdir in /tmp/transmog-install.*) ;; *) die "unexpected temporary directory on the router: $rdir" ;; esac
remote "cat >'$rdir/transmog'" <"$BIN"
for f in init hotplug switch nginx; do
	remote "cat >'$rdir/transmog.$f'" <"$ROOT/deploy/transmog.$f"
done
[ -n "$seed" ] && remote "cat >'$rdir/config.json'" <"$seed"

# ---------------------------------------------------------------------------
# Install. Messages go to stderr; the last line on stdout is "<lan> <name>",
# the page's LAN address and how http://transmog/ is served (nginx, hosts or
# none).

echo "installing"
cat >"$ldir/install.sh" <<'EOF'
set -eu
dir=$1
seedmode=$2
# Private by default; installed files get their modes explicitly.
umask 077
trap 'rm -rf "$dir"' EXIT
exec 3>&1 1>&2

bin=$dir/transmog
chmod 755 "$bin"
# Refuse a binary that does not run here (wrong architecture, truncated copy).
if ! "$bin" version >/dev/null 2>&1; then
	echo "install: the new binary does not run on this router (wrong architecture or a truncated copy); nothing was changed"
	exit 1
fi

# Flash is small: make sure the binary fits before replacing anything.
need=$(($(wc -c <"$bin") / 1024 + 512))
fs=/overlay
[ -d "$fs" ] || fs=/usr/bin
have=$(df -k "$fs" 2>/dev/null | awk 'END {print $(NF-2)}')
case $have in
'' | *[!0-9]*) ;;
*)
	if [ "$have" -lt "$need" ]; then
		echo "install: not enough flash: need ${need} KB, have ${have} KB on $fs; nothing was changed"
		exit 1
	fi
	;;
esac

mkdir -p /etc/transmog
(umask 022 && mkdir -p /etc/hotplug.d/iface)
chmod 700 /etc/transmog
# The same binary again (a config-only update, a repeated install) is not
# written to flash a second time.
if command -v cmp >/dev/null 2>&1 && cmp -s "$bin" /usr/bin/transmog; then
	echo "binary: unchanged"
else
	cp "$bin" /usr/bin/transmog.new
	chmod 755 /usr/bin/transmog.new
	mv -f /usr/bin/transmog.new /usr/bin/transmog
fi

conf=/etc/transmog/config.json
case $seedmode in
replace)
	if [ -f "$conf" ]; then
		cp "$conf" "$conf.bak"
		chmod 600 "$conf.bak"
		echo "config: replaced by CONFIG (previous one in $conf.bak)"
	else
		echo "config: installed from CONFIG"
	fi
	cp "$dir/config.json" "$conf.new" && chmod 600 "$conf.new" && mv -f "$conf.new" "$conf"
	;;
first)
	if [ -f "$conf" ]; then
		echo "config: kept the router's own"
	else
		cp "$dir/config.json" "$conf.new" && chmod 600 "$conf.new" && mv -f "$conf.new" "$conf"
		echo "config: copied config.local.json"
	fi
	;;
*)
	if [ -f "$conf" ]; then
		echo "config: kept the router's own"
	else
		echo "config: none yet; transmog runs with defaults"
	fi
	;;
esac

cp "$dir/transmog.init" /etc/init.d/transmog
chmod 755 /etc/init.d/transmog
cp "$dir/transmog.hotplug" /etc/hotplug.d/iface/99-transmog
chmod 644 /etc/hotplug.d/iface/99-transmog

files="/usr/bin/transmog /etc/transmog/ /etc/init.d/transmog /etc/hotplug.d/iface/99-transmog"

# GL.iNet side switch: point it at transmog.sh, unless it was deliberately
# given another function. Selecting it does not run it: the exit node only
# changes on the next flip.
if [ -x /etc/rc.button/switch ] && uci -q get switch-button.@main[0] >/dev/null 2>&1; then
	(umask 022 && mkdir -p /etc/gl-switch.d)
	cp "$dir/transmog.switch" /etc/gl-switch.d/transmog.sh
	chmod 755 /etc/gl-switch.d/transmog.sh
	files="$files /etc/gl-switch.d/transmog.sh"
	func=$(uci -q get switch-button.@main[0].func || true)
	if [ -z "$func" ] || [ "$func" = transmog ]; then
		uci set switch-button.@main[0].func=transmog
		uci commit switch-button
	else
		echo "note: the side switch is set to \"$func\"; leaving it (select transmog with: uci set switch-button.@main[0].func=transmog)"
	fi
fi

# The LAN address, as transmog finds it: the lan interface's first IPv4
# address. uci may hold a list, or CIDR notation.
lan=
prefix=
if command -v ifstatus >/dev/null 2>&1 && command -v jsonfilter >/dev/null 2>&1; then
	st=$(ifstatus lan 2>/dev/null || true)
	if [ -n "$st" ]; then
		lan=$(echo "$st" | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null || true)
		prefix=$(echo "$st" | jsonfilter -e '@["ipv4-address"][0].mask' 2>/dev/null || true)
	fi
fi
if [ -z "$lan" ]; then
	# shellcheck disable=SC2046 # a list: take the first word
	set -- $(uci -q get network.lan.ipaddr 2>/dev/null || true)
	lan=${1:-}
	case $lan in */*) prefix=${lan#*/} ;; esac
	lan=${lan%%/*}
fi
case $lan in
*[!0-9.]* | '' | *..* | .* | *.) lan= ;;
*.*.*.*) ;;
*) lan= ;;
esac
if [ -z "$lan" ]; then
	lan=192.168.8.1
	echo "note: could not read the LAN address; assuming $lan"
fi
case $prefix in '' | *[!0-9]*) prefix=24 ;; esac
[ "$prefix" -le 32 ] || prefix=24
# The LAN network in CIDR notation, for allow rules.
lannet=$(echo "$lan" | awk -F. -v p="$prefix" '{
	ip = (($1 * 256 + $2) * 256 + $3) * 256 + $4
	size = 2 ^ (32 - p); net = ip - ip % size
	printf "%d.%d.%d.%d/%d", int(net / 16777216) % 256, int(net / 65536) % 256, int(net / 256) % 256, net % 256, p
}')

# The names first: one /etc/hosts line, read by dnsmasq and AdGuard Home.
name=none
entry="$lan transmog transmog.lan # transmog"
if [ -f /etc/hosts ]; then
	if ! grep -qxF "$entry" /etc/hosts; then
		t=$(mktemp)
		{ grep -v ' # transmog$' /etc/hosts || true; echo "$entry"; } >"$t"
		# Never from an empty copy (a full /tmp): that would empty the file.
		if [ -s "$t" ]; then cat "$t" >/etc/hosts; fi
		rm -f "$t"
		if [ -x /etc/init.d/dnsmasq ]; then
			/etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
		fi
	fi
	if [ -x /etc/init.d/dnsmasq ] || [ -x /etc/init.d/adguardhome ]; then
		name=hosts
	fi
fi

# Then GL's web server: a block that forwards only those names to :8088.
if [ -d /etc/nginx/conf.d ] && [ -x /etc/init.d/nginx ] && command -v nginx >/dev/null 2>&1; then
	t=/etc/nginx/conf.d/transmog.conf
	sed -e "s|@LAN@|$lan|g" -e "s|@LANNET@|$lannet|g" "$dir/transmog.nginx" >"$t"
	chmod 644 "$t"
	if grep -q '@[A-Z]*@' "$t"; then
		rm -f "$t"
		echo "note: the web server block has an unknown placeholder; the page stays at http://$lan:8088/"
	elif nginx -t >/dev/null 2>&1; then
		# GL's init script has no reload, so /etc/init.d/nginx reload does nothing.
		nginx -s reload
		files="$files $t"
		name=nginx
	else
		rm -f "$t"
		echo "note: the router's web server did not accept the transmog block; the page stays at http://$lan:8088/"
	fi
fi

touch /etc/sysupgrade.conf
for f in $files; do
	grep -qxF "$f" /etc/sysupgrade.conf || echo "$f" >>/etc/sysupgrade.conf
done
/etc/init.d/transmog enable
# The egress observers and the firmware check speak HTTPS. Without CA
# certificates every certificate fails and those checks warn (never pass
# falsely), so say so now. transmog reads a bundle file or every file in
# /etc/ssl/certs/, where OpenWrt's ca-certificates package puts them one
# per file. GL firmware ships them; a plain OpenWrt build may not.
cas=no
for c in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/ssl/certs/*; do
	if [ -f "$c" ] && [ -s "$c" ]; then
		cas=yes
		break
	fi
done
if [ "$cas" = no ]; then
	echo "note: no CA certificates in /etc/ssl/certs/; the public IP and firmware checks will warn until they are installed: opkg install ca-bundle (apk add ca-bundle on OpenWrt 25 and later)"
fi
echo "installed: $(/usr/bin/transmog version)"
echo "$lan $name" >&3
EOF
result=$(remote "sh -s -- '$rdir' $seedmode" <"$ldir/install.sh") || die "install failed on the router"
lan=${result% *}
name=${result#* }
rdir=

if [ "$setup" = yes ]; then
	echo "running transmog setup on the router"
	remote_tty /usr/bin/transmog setup || echo "install: setup did not finish; run it later with: ssh $DEST transmog setup" >&2
fi

up=yes
remote 'sh -s' <<'EOF' || up=no
umask 077
/etc/init.d/transmog restart 2>/dev/null
# 8088 is 1F98 in /proc/net/tcp; state 0A is LISTEN.
i=0
until awk '$2 ~ /:1F98$/ && $4 == "0A" {f = 1} END {exit !f}' /proc/net/tcp /proc/net/tcp6 2>/dev/null; do
	i=$((i + 1))
	if [ "$i" -ge 15 ]; then
		echo "warning: nothing listening on :8088 after 15 s"
		exit 3
	fi
	sleep 1
done
echo "running: $(/usr/bin/transmog version)"
EOF

# Ask for the page by name, as a browser on the LAN would: a 200 alone could
# be GL's admin panel answering instead. Skipped without curl or off the LAN.
url=http://$lan:8088/
if [ "$up" = no ]; then
	echo "The page did not come up. See why with: ssh $DEST logread -e transmog"
	echo "Once it is up: $url"
	name=down
fi
case $name in
nginx)
	page=$(curl -s --max-time 5 --resolve "transmog:80:$lan" http://transmog/ 2>/dev/null | grep -o '<title>[^<]*' | head -n 1 || true)
	case $page in
	'<title>transmog'* | '') echo "open http://transmog/ (or $url)" ;;
	*) echo "note: http://transmog/ shows the router's own page, not transmog; open $url" ;;
	esac
	;;
hosts) echo "open $url (or http://transmog:8088/)" ;;
down) ;;
*) echo "open $url" ;;
esac
if [ "$configured" = no ] && [ "$seedmode" = none ] && [ "$setup" = no ]; then
	echo "No config yet: transmog checks what it can and says what each other check needs."
	echo "Settings are on the page, or confirm discovered values with: sh $0 --setup $DEST"
fi
