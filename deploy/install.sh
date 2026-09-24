#!/bin/sh
# Install or update transmog on the Beryl. Run from the repository root,
# normally via `make deploy-beryl`. POSIX sh; works from macOS and Linux.
#
#   BERYL=root@192.168.8.1   ssh destination
#   BIN=dist/transmog-linux-arm64
#   CONFIG=config.local.json  copied to /etc/transmog/config.json (mode 0600)
#
# Files installed, all listed in /etc/sysupgrade.conf so firmware upgrades
# keep them:
#   /usr/bin/transmog  /etc/transmog/  /etc/init.d/transmog
#   /etc/hotplug.d/iface/99-transmog  /etc/gl-switch.d/transmog.sh
#
# The side switch is pointed at transmog.sh (switch-button func "transmog").
# GL firmware 4.8's UI cannot select custom switch scripts, so uci does it.

set -eu

BERYL=${BERYL:-root@192.168.8.1}
BIN=${BIN:-dist/transmog-linux-arm64}
CONFIG=${CONFIG:-config.local.json}

die() {
	echo "install: $*" >&2
	exit 1
}

[ -f "$BIN" ] || die "missing $BIN (run: make build-beryl)"
[ -f "$CONFIG" ] || die "missing $CONFIG (copy config.local.json.example and fill it in)"
[ -f deploy/transmog.init ] || die "run from the repository root"

# Dropbear has no SFTP server; -O makes OpenSSH's scp use the old protocol.
echo "copying to $BERYL"
scp -O -q "$BIN" "$BERYL:/tmp/transmog.new"
scp -O -q "$CONFIG" "$BERYL:/tmp/transmog-config.new"
scp -O -q deploy/transmog.init "$BERYL:/tmp/transmog-init.new"
scp -O -q deploy/transmog.hotplug "$BERYL:/tmp/transmog-hotplug.new"
scp -O -q deploy/transmog.switch "$BERYL:/tmp/transmog-switch.new"

echo "installing"
ssh "$BERYL" 'sh -s' <<'EOF'
set -eu
cleanup() { rm -f /tmp/transmog.new /tmp/transmog-config.new /tmp/transmog-init.new /tmp/transmog-hotplug.new /tmp/transmog-switch.new; }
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
mv /tmp/transmog-config.new /etc/transmog/config.json
chmod 600 /etc/transmog/config.json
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

touch /etc/sysupgrade.conf
for f in /usr/bin/transmog /etc/transmog/ /etc/init.d/transmog /etc/hotplug.d/iface/99-transmog /etc/gl-switch.d/transmog.sh; do
	grep -qxF "$f" /etc/sysupgrade.conf || echo "$f" >>/etc/sysupgrade.conf
done

/etc/init.d/transmog enable
/etc/init.d/transmog restart
sleep 3
echo "version: $(/usr/bin/transmog version)"
logread -e transmog 2>/dev/null | tail -n 5 || true
netstat -ltn 2>/dev/null | grep ':8088 ' || echo "warning: nothing listening on :8088 yet"
EOF

echo "open http://192.168.8.1:8088/"
