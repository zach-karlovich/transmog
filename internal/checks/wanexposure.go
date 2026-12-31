package checks

// wan-exposure: what can the hotel network reach on the router itself?
//
// The router is a guest on someone else's network. The check lists the
// sockets listening on the WAN address (or on every address) and asks the
// firewall configuration whether WAN input reaches them: the wan zone's
// input policy and any rule accepting input from wan. Port forwards from
// the WAN are exposure too. Nothing is sent; no one is scanned.
//
// A forwarding from wan into Tailscale's own zone is noted, not failed,
// unless that zone masquerades. Without masquerading, a packet from the
// upstream network keeps its own address inside the tunnel, and the tailnet
// accepts that address from this router only when the uplink's subnet is a
// shared route, which tailnet-routes checks. With masquerading the packet
// would carry the router's tailnet address, and the forwarding is a fail.
// (Seen on GL firmware 4.8: the config has such a forwarding, and
// tailscaled's own rule accepts every packet headed into its interface
// before the zone rules run, so removing the entry would change nothing.)
//
// A pass proves: listeners were read (positive control) and the firewall
// config lets none of them, and no port forward, be reached from the WAN.
// The DHCP client ports (udp/68, udp/546) are not services: udhcpc and
// odhcp6c hold them open while renewing a lease, and OpenWrt's default
// rules accept them from the WAN so the hotel's server can answer.
//
// A pass does NOT prove: what firewall include scripts add at runtime (GL
// ships several); it reads /etc/config/firewall, not the live iptables.
// From that file it reads the wan zone's input policy, rules and redirects
// whose source is wan or '*', forwardings from wan, and the default forward
// policy. An uplink placed in a zone with another name is not followed.
// Masquerading is read from the zone's masq options only, not from nat
// rules or include scripts.

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// WANExposure compares listening sockets with the WAN firewall policy.
type WANExposure struct {
	Net           Network
	ReadFirewall  func() ([]platform.UCISection, error) // /etc/config/firewall
	ReadListeners func() ([]platform.Listener, error)
}

func (WANExposure) Info() Info {
	return Info{ID: "wan-exposure", Category: "router", Scope: ScopeRouter}
}

func (c WANExposure) Run(context.Context) Outcome {
	const expected = "no service or port forward open to the WAN"
	fw, err := c.ReadFirewall()
	if err != nil {
		return Outcome{Status: Warn, Value: "firewall unreadable", Expected: expected, Detail: err.Error()}
	}
	listeners, err := c.ReadListeners()
	if err != nil || len(listeners) == 0 {
		return Outcome{Status: Warn, Value: "sockets unreadable", Expected: expected, Detail: fmt.Sprint("no listening sockets read: ", err)}
	}
	policy, ok := wanInputPolicy(fw)
	if !ok {
		return Outcome{Status: Warn, Value: "no wan zone", Expected: expected, Detail: "the firewall config has no zone named wan"}
	}

	wanAddrs := map[netip.Addr]bool{}
	for _, l := range c.Net.Locals {
		if l.Interface == c.Net.Gateway.Interface {
			wanAddrs[l.Addr] = true
		}
	}
	var open, reachable, dhcp []string
	for _, l := range listeners {
		if !l.Wildcard() && !wanAddrs[l.Addr] {
			continue
		}
		port := l.Proto + "/" + strconv.Itoa(int(l.Port))
		reachable = append(reachable, port)
		if policy == "ACCEPT" || wanRuleAccepts(fw, l) {
			if dhcpClientPort(l) {
				dhcp = append(dhcp, port)
				continue
			}
			open = append(open, listenerLabel(l))
		}
	}
	forwards, passthrough, tunnel := wanForwards(fw)

	var notes []string
	if dhcp = uniqStrings(dhcp); len(dhcp) > 0 {
		notes = append(notes, "DHCP client port "+strings.Join(dhcp, " and ")+" open to the WAN so the uplink can renew its lease (expected, not a service)")
	}
	if len(passthrough) > 0 {
		notes = append(notes, "WAN to LAN allowed for "+strings.Join(passthrough, ", ")+" (OpenWrt defaults; remove the rules if nothing on the LAN needs them)")
	}
	for _, zone := range uniqStrings(tunnel) {
		notes = append(notes, "forwarding from wan to "+zone+" not counted: the zone does not masquerade, so a packet from the hotel network keeps its own address, which the tailnet accepts only if the WAN subnet is shared (see tailnet-routes)")
	}
	if len(open)+len(forwards) > 0 {
		var all []string
		all = append(all, open...)
		all = append(all, forwards...)
		return Outcome{Status: Fail, Value: fmt.Sprintf("%d open to the WAN", len(all)), Expected: expected,
			Detail: strings.Join(append([]string{"The hotel network can reach " + summarize(all, 8)}, notes...), "; ")}
	}
	return Outcome{Status: Pass, Value: "nothing open", Expected: expected,
		Detail: strings.Join(append([]string{fmt.Sprintf("%d services listen on the WAN side (%s); WAN input policy %s and no rule opens them",
			len(uniqStrings(reachable)), summarize(uniqStrings(reachable), 6), policy)}, notes...), "; ")}
}

// dhcpClientPort reports whether l is where a DHCP client (v4 or v6) waits
// for the server's reply.
func dhcpClientPort(l platform.Listener) bool {
	return l.Proto == "udp" && (l.Port == 68 && !l.Addr.Is6() || l.Port == 546 && !l.Addr.Is4())
}

// listenerLabel names a socket for people: "tcp/22 on every address".
func listenerLabel(l platform.Listener) string {
	if l.Wildcard() {
		return fmt.Sprintf("%s/%d on every address", l.Proto, l.Port)
	}
	return l.String()
}

// wanInputPolicy is the wan zone's input policy, falling back to the
// defaults section as fw3 does.
func wanInputPolicy(fw []platform.UCISection) (string, bool) {
	def := "ACCEPT" // fw3's own default when nothing is configured
	for _, s := range fw {
		if s.Type == "defaults" && s.Get("input") != "" {
			def = s.Get("input")
		}
	}
	for _, s := range fw {
		if s.Type == "zone" && s.Get("name") == "wan" {
			if p := s.Get("input"); p != "" {
				return strings.ToUpper(p), true
			}
			return strings.ToUpper(def), true
		}
	}
	return "", false
}

// wanRuleAccepts reports whether an enabled rule accepts input from wan to
// this listener's protocol, port and address family.
func wanRuleAccepts(fw []platform.UCISection, l platform.Listener) bool {
	for _, s := range fw {
		if s.Type != "rule" || !fromWAN(s) || s.Get("dest") != "" ||
			s.Get("enabled") == "0" || !strings.EqualFold(s.Get("target"), "ACCEPT") {
			continue
		}
		switch s.Get("family") {
		case "ipv4":
			if l.Addr.Is6() && !l.Wildcard() {
				continue
			}
		case "ipv6":
			if l.Addr.Is4() {
				continue
			}
		}
		if protoMatches(s.Get("proto"), l.Proto) && portMatches(s.Get("dest_port"), l.Port) {
			return true
		}
	}
	return false
}

// fromWAN reports whether a section's source includes the wan zone: by
// name, or as '*', which fw3 and fw4 read as every zone.
func fromWAN(s platform.UCISection) bool {
	return s.Get("src") == "wan" || s.Get("src") == "*"
}

func protoMatches(spec, proto string) bool {
	if spec == "" || spec == "all" {
		return true
	}
	for _, p := range strings.Fields(spec) {
		if p == proto || p == "tcpudp" {
			return true
		}
	}
	return false
}

// portMatches handles "22", "33434:33689", "67-68" and space-separated lists.
func portMatches(spec string, port uint16) bool {
	if spec == "" {
		return true
	}
	for _, p := range strings.Fields(spec) {
		lo, hi, isRange := strings.Cut(strings.ReplaceAll(p, "-", ":"), ":")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		if int(port) >= a && int(port) <= b {
			return true
		}
	}
	return false
}

// wanForwards lists what lets the WAN reach past the router (exposure):
// port forwards, a forwarding from the wan zone, and a default forward
// policy of ACCEPT, which is what WAN to LAN traffic falls through to. It
// also lists protocol passthrough rules from WAN to LAN and forwardings into
// a Tailscale zone that does not masquerade (both noted, not failed).
func wanForwards(fw []platform.UCISection) (forwards, passthrough, tunnel []string) {
	for _, s := range fw {
		if s.Type == "defaults" && strings.EqualFold(s.Get("forward"), "ACCEPT") {
			forwards = append(forwards, "the default forward policy is ACCEPT, so the WAN can reach LAN devices")
		}
		if !fromWAN(s) || s.Get("enabled") == "0" {
			continue
		}
		switch {
		case s.Type == "forwarding" && plainTailscaleZone(fw, s.Get("dest")):
			tunnel = append(tunnel, s.Get("dest"))
		case s.Type == "forwarding":
			forwards = append(forwards, "forwarding from wan to "+orDefault(s.Get("dest"), "every zone")+" (all traffic)")
		case s.Type == "redirect" && (s.Get("target") == "" || strings.EqualFold(s.Get("target"), "DNAT")):
			forwards = append(forwards, fmt.Sprintf("port forward %s/%s to %s:%s",
				orDefault(s.Get("proto"), "tcp udp"), orDefault(s.Get("src_dport"), "any"), s.Get("dest_ip"), orDefault(s.Get("dest_port"), s.Get("src_dport"))))
		case s.Type == "rule" && (s.Get("dest") == "lan" || s.Get("dest") == "*") && strings.EqualFold(s.Get("target"), "ACCEPT"):
			what := orDefault(s.Get("proto"), "all")
			if s.Get("family") != "" {
				what = s.Get("family") + " " + what
			}
			if port := s.Get("dest_port"); port != "" {
				what += "/" + port
			}
			passthrough = append(passthrough, what)
		}
	}
	return forwards, passthrough, tunnel
}

// plainTailscaleZone reports whether the zone called name holds Tailscale's
// interface and nothing else, and does not masquerade. Anything it cannot
// tell (no such zone, a zone given by network, another device, a masq value
// it does not know) is false, so the forwarding into it counts as exposure.
func plainTailscaleZone(fw []platform.UCISection, name string) bool {
	for _, s := range fw {
		if s.Type != "zone" || name == "" || s.Get("name") != name {
			continue
		}
		devices := strings.Fields(strings.Join(s.Options["device"], " "))
		if len(devices) == 0 || len(s.Options["network"]) > 0 || !uciOff(s.Get("masq")) || !uciOff(s.Get("masq6")) {
			return false
		}
		for _, d := range devices {
			if !platform.IsTailscaleInterface(d) {
				return false
			}
		}
		return true
	}
	return false
}

// uciOff reports whether a boolean option is unset or one of the values the
// firewall reads as false.
func uciOff(v string) bool {
	switch strings.ToLower(v) {
	case "", "0", "no", "off", "false", "disabled":
		return true
	}
	return false
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func uniqStrings(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
