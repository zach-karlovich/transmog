#!/bin/sh
# Install, update or remove transmog on a GL.iNet router, from a laptop.
# POSIX sh; works from macOS and Linux. Runs from the repository (make
# deploy-beryl) or from an unpacked release (sh install.sh).
#
#   sh install.sh [root@192.168.8.1]              install or update
#   sh install.sh --uninstall [root@192.168.8.1]  remove (keeps /etc/transmog)
#
#   BIN=...      binary to install (default: ./transmog in a release,
#                dist/transmog-linux-arm64 in the repository)
#   CONFIG=...   copy this file to /etc/transmog/config.json, replacing it
#
# Config: an update never touches the router's config (edit it there with
# `transmog setup`). A first install copies config.local.json when there is
# one next to this script, and otherwise runs `transmog setup` on the router.
#
# Files installed, all listed in /etc/sysupgrade.conf so firmware upgrades
# keep them:
#   /usr/bin/transmog  /etc/transmog/  /etc/init.d/transmog
#   /etc/hotplug.d/iface/99-transmog  /etc/gl-switch.d/transmog.sh
#   /etc/nginx/conf.d/transmog.conf
#
# http://transmog/ opens the page: one line in /etc/hosts gives the names
# transmog and transmog.lan the LAN address (AdGuard Home, which answers the
# LAN, and dnsmasq both read it; AdGuard notices the change without a
# restart), and a server block in GL's web server forwards only those names
# to :8088.
# nginx checks its config before reloading; if it objects, the block is
# removed again and the page stays at http://<LAN IP>:8088/.
#
# The side switch, when the model has one, is pointed at transmog.sh
# (switch-button func "transmog"); GL 4.8's UI cannot select custom scripts.

set -eu

die() {
	echo "install: $*" >&2
	exit 1
}

mode=install
if [ "${1:-}" = "--uninstall" ]; then
	mode=uninstall
	shift
fi
DEST=${1:-${BERYL:-root@192.168.8.1}}

# The repository keeps this script in deploy/; a release keeps it at the top.
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/deploy/transmog.init" ]; then
	ROOT=$here
elif [ -f "$here/transmog.init" ]; then
	ROOT=$(dirname "$here")
else
	die "cannot find deploy/transmog.init next to this script"
fi

if [ "$mode" = uninstall ]; then
	echo "removing transmog from $DEST (config and journal in /etc/transmog are kept)"
	ssh "$DEST" 'sh -s' <<'EOF'
set -u
[ -x /etc/init.d/transmog ] && { /etc/init.d/transmog stop; /etc/init.d/transmog disable; } 2>/dev/null
# Remove any kill switch rule so the LAN is never left blocked.
while ip rule del priority 5299 2>/dev/null; do :; done
if [ "$(uci -q get switch-button.@main[0].func)" = transmog ]; then
	uci delete switch-button.@main[0].func && uci commit switch-button
fi
rm -f /usr/bin/transmog /etc/init.d/transmog /etc/hotplug.d/iface/99-transmog /etc/gl-switch.d/transmog.sh
if [ -f /etc/nginx/conf.d/transmog.conf ]; then
	rm -f /etc/nginx/conf.d/transmog.conf
	nginx -s reload 2>/dev/null
fi
if grep -q ' # transmog$' /etc/hosts 2>/dev/null; then
	grep -v ' # transmog$' /etc/hosts >/tmp/hosts.new
	cat /tmp/hosts.new >/etc/hosts && rm -f /tmp/hosts.new
	/etc/init.d/dnsmasq reload 2>/dev/null
fi
if [ -f /etc/sysupgrade.conf ]; then
	grep -vxF -e /usr/bin/transmog -e /etc/init.d/transmog -e /etc/hotplug.d/iface/99-transmog \
		-e /etc/gl-switch.d/transmog.sh -e /etc/nginx/conf.d/transmog.conf /etc/sysupgrade.conf >/tmp/sysupgrade.conf.new || true
	cat /tmp/sysupgrade.conf.new >/etc/sysupgrade.conf && rm -f /tmp/sysupgrade.conf.new
fi
echo "removed. The exit node setting was left as it is. To remove the config too: rm -rf /etc/transmog"
EOF
	exit 0
fi

if [ -z "${BIN:-}" ]; then
	BIN=$ROOT/transmog
	[ -f "$BIN" ] || BIN=$ROOT/dist/transmog-linux-arm64
fi
[ -f "$BIN" ] || die "missing $BIN (in the repository: make build-beryl)"

# Decide what to do about the config before touching the router.
configured=no
ssh "$DEST" test -f /etc/transmog/config.json && configured=yes
seed=
if [ -n "${CONFIG:-}" ]; then
	[ -f "$CONFIG" ] || die "missing $CONFIG"
	seed=$CONFIG
elif [ "$configured" = no ] && [ -f "$ROOT/config.local.json" ]; then
	seed=$ROOT/config.local.json
fi

# Dropbear has no SFTP server; -O makes OpenSSH's scp use the old protocol.
echo "copying to $DEST"
scp -O -q "$BIN" "$DEST:/tmp/transmog.new"
[ -n "$seed" ] && scp -O -q "$seed" "$DEST:/tmp/transmog-config.new"
scp -O -q "$ROOT/deploy/transmog.init" "$DEST:/tmp/transmog-init.new"
scp -O -q "$ROOT/deploy/transmog.hotplug" "$DEST:/tmp/transmog-hotplug.new"
scp -O -q "$ROOT/deploy/transmog.switch" "$DEST:/tmp/transmog-switch.new"
scp -O -q "$ROOT/deploy/transmog.nginx" "$DEST:/tmp/transmog-nginx.new"

echo "installing"
ssh "$DEST" 'sh -s' <<'EOF'
set -eu
cleanup() { rm -f /tmp/transmog.new /tmp/transmog-config.new /tmp/transmog-init.new /tmp/transmog-hotplug.new /tmp/transmog-switch.new /tmp/transmog-nginx.new; }
trap cleanup EXIT

# Refuse a binary that does not run here (wrong architecture, truncated copy).
chmod 755 /tmp/transmog.new
/tmp/transmog.new version >/dev/null || { echo "new binary does not run on this router" >&2; exit 1; }

# Flash is small: make sure the binary fits before replacing anything.
need=$(( $(wc -c </tmp/transmog.new) / 1024 + 512 ))
have=$(df -k /overlay 2>/dev/null | awk 'NR==2 {print $4}')
if [ -n "$have" ] && [ "$have" -lt "$need" ]; then
	echo "not enough flash: need ${need} KB, have ${have} KB on /overlay" >&2
	exit 1
fi

mkdir -p /etc/transmog /etc/hotplug.d/iface /etc/gl-switch.d
chmod 700 /etc/transmog
mv /tmp/transmog.new /usr/bin/transmog
if [ -f /tmp/transmog-config.new ]; then
	[ -f /etc/transmog/config.json ] && cp /etc/transmog/config.json /etc/transmog/config.json.bak
	mv /tmp/transmog-config.new /etc/transmog/config.json
	chmod 600 /etc/transmog/config.json
fi
mv /tmp/transmog-init.new /etc/init.d/transmog
chmod 755 /etc/init.d/transmog
mv /tmp/transmog-hotplug.new /etc/hotplug.d/iface/99-transmog
chmod 644 /etc/hotplug.d/iface/99-transmog
mv /tmp/transmog-switch.new /etc/gl-switch.d/transmog.sh
chmod 755 /etc/gl-switch.d/transmog.sh

# Point the side switch at transmog.sh, unless it was deliberately given
# another function. Selecting it does not run it: the exit node only changes
# on the next flip.
if [ ! -x /etc/rc.button/switch ] || ! uci -q get switch-button.@main[0] >/dev/null; then
	echo "note: this model has no side switch; use the GL UI to turn the exit node on and off"
else
	func=$(uci -q get switch-button.@main[0].func || true)
	if [ -z "$func" ] || [ "$func" = transmog ]; then
		uci set switch-button.@main[0].func=transmog
		uci commit switch-button
	else
		echo "note: side switch is set to \"$func\"; leaving it (select transmog with: uci set switch-button.@main[0].func=transmog)"
	fi
fi

# http://transmog/: the names first, then the web server block.
lan=$(uci -q get network.lan.ipaddr || echo 192.168.8.1)
entry="$lan transmog transmog.lan # transmog"
if ! grep -qxF "$entry" /etc/hosts; then
	{ grep -v ' # transmog$' /etc/hosts; echo "$entry"; } >/tmp/hosts.new
	cat /tmp/hosts.new >/etc/hosts && rm -f /tmp/hosts.new
	/etc/init.d/dnsmasq reload
fi
if [ -d /etc/nginx/conf.d ] && [ -x /etc/init.d/nginx ]; then
	sed "s/@LAN@/$lan/g" /tmp/transmog-nginx.new >/etc/nginx/conf.d/transmog.conf
	if nginx -t >/dev/null 2>&1; then
		# GL's init script has no reload, so /etc/init.d/nginx reload does nothing.
		nginx -s reload
	else
		rm -f /etc/nginx/conf.d/transmog.conf
		echo "note: the router's web server did not accept the transmog block; the page stays at http://$lan:8088/"
	fi
fi

touch /etc/sysupgrade.conf
for f in /usr/bin/transmog /etc/transmog/ /etc/init.d/transmog /etc/hotplug.d/iface/99-transmog /etc/gl-switch.d/transmog.sh \
	/etc/nginx/conf.d/transmog.conf; do
	grep -qxF "$f" /etc/sysupgrade.conf || echo "$f" >>/etc/sysupgrade.conf
done
/etc/init.d/transmog enable
echo "version: $(/usr/bin/transmog version)"
EOF

# A first install without a config: set it up interactively on the router.
if [ "$configured" = no ] && [ -z "$seed" ]; then
	echo "no config yet: running transmog setup on the router"
	ssh -t "$DEST" /usr/bin/transmog setup || die "setup did not finish; run it later: ssh $DEST transmog setup"
fi

ssh "$DEST" 'sh -s' <<'EOF'
/etc/init.d/transmog restart 2>/dev/null
i=0
until netstat -ltn 2>/dev/null | grep -q ":8088 "; do
	i=$((i + 1))
	[ "$i" -ge 15 ] && { echo "warning: nothing listening on :8088 after 15 s; see logread -e transmog"; exit 0; }
	sleep 1
done
echo "running: $(/usr/bin/transmog version)"
EOF
lan=$(ssh "$DEST" 'uci -q get network.lan.ipaddr' 2>/dev/null || echo 192.168.8.1)
# Ask for the page by name, as a browser on the LAN would: a 200 alone could
# be GL's admin panel answering instead. Skipped without curl or off the LAN.
page=$(curl -s --max-time 5 --resolve "transmog:80:$lan" http://transmog/ 2>/dev/null | grep -o '<title>[^<]*' | head -n 1 || true)
if [ "$page" = "<title>transmog" ]; then
	echo "open http://transmog/ (or http://$lan:8088/)"
elif [ -n "$page" ]; then
	echo "note: http://transmog/ shows the router's own page, not transmog; open http://$lan:8088/"
elif ssh "$DEST" test -f /etc/nginx/conf.d/transmog.conf; then
	echo "open http://transmog/ (or http://$lan:8088/)"
else
	echo "open http://$lan:8088/"
fi
