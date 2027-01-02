package main

// The words of help: what each command, headline, row and setting means.
// help.go lays them out. Keep them short, and about what a person can do.

import (
	"io"
	"os"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/paths"
	"github.com/zach-karlovich/transmog/internal/platform"
)

const (
	onComputer = checks.ScopeComputer
	onClient   = checks.ScopeClient
	onRouter   = checks.ScopeRouter
)

// intro opens `transmog help`.
var intro = map[checks.Scope]string{
	onComputer: `transmog checks whether this computer's traffic really leaves through your VPN or exit node, and says "Protected" only when it has proof.`,
	onRouter:   `transmog checks this travel router: its own security settings, where traffic exits and, with a tunnel home, that the tunnel holds. It says "Protected" only when it has proof.`,
	onClient:   `transmog checks, from this laptop, the travel router it is behind: that it really is behind it, and where traffic exits. It says "Protected" only when it has proof.`,
}

// commands lists every command, in the order help lists them. dispatch and
// help read this one list, so a command cannot exist without its help. It
// is a function, not a variable, because the help command reads the list
// it is in.
func commands() []command {
	return []command{
		{name: "run", run: run, on: map[checks.Scope]page{
			onComputer: {
				line: "Check now and show the result",
				about: "It looks at where this computer's traffic goes and compares that with what you approved in setup. " +
					"It changes nothing, and saves nothing unless you pass --out.",
				examples: [][2]string{
					{"transmog run", "Check now"},
					{"transmog run -v", "Check now, with every detail"},
					{`transmog run -q || say "VPN"`, "In a script: only green exits 0"},
				},
				more: exitCodesBlock,
			},
			onRouter: {
				line: "Run every check once and show the result",
				about: "It checks the router's own settings, where its traffic exits and, with a tunnel home, that the tunnel holds. " +
					"It changes nothing on the router. The result is also saved as JSON in /tmp/transmog.",
				examples: [][2]string{
					{"transmog run", "Check now"},
					{"transmog run -v", "Check now, with every detail"},
					{"transmog run --speed", "Also measure the speed"},
				},
				more: exitCodesBlock,
			},
			onClient: {
				line: "Check the travel router's network from this laptop",
				about: "It checks that this laptop is behind the travel router, and where its traffic exits. " +
					"The result is also saved as JSON in the folder runs.",
				examples: [][2]string{
					{"transmog run", "Check now"},
					{"transmog run -v", "Check now, with every detail"},
					{"transmog run --scope computer", "Judge this laptop on its own instead"},
				},
				more: exitCodesBlock,
			},
		}},
		{name: "setup", run: func(args []string, stdout, stderr io.Writer) int {
			return setupMain(args, os.Stdin, stdout, stderr)
		}, on: map[checks.Scope]page{
			onComputer: {
				line: "Answer two questions to set transmog up, or change an answer",
				about: "It looks at where this computer's traffic comes out and who answers DNS, asks whether to approve each, " +
					"and writes your settings file. You do not have to know any addresses: turn your VPN or exit node on first, and setup shows what it sees.",
				more: setupAnswersBlock,
				examples: [][2]string{
					{"transmog setup", "Set up, or change an answer"},
					{"transmog config", "See what is approved now"},
				},
			},
			onRouter: {
				line: "Create or update the router's settings",
				about: "It finds what the router already knows (its LAN address, and with Tailscale the exit node, the home IP and " +
					"the home server) and asks only to confirm. An existing settings file is the starting point: what setup does not manage is kept as it is.",
				examples: [][2]string{
					{"transmog setup", "Confirm each value"},
					{"transmog setup --yes", "Ask nothing, take what was found"},
				},
			},
		}},
		{name: "config", run: configMain, on: everywhere(page{
			line:  "Show your settings and where they are kept",
			about: "It prints the settings file transmog reads here, and what is approved in it. It contacts nothing and changes nothing.",
		})},
		{name: "serve", run: serveMain, on: map[checks.Scope]page{
			onRouter: {
				line: "Keep checking on a schedule, with a status page",
				about: "It runs the checks every 15 minutes and when the tunnel setting changes, and serves the status page on the " +
					"router's LAN and tailnet addresses, port 8088. It never listens on the WAN. install.sh sets it up as a service.",
			},
			onClient: {
				line:  "Keep checking on a schedule, with a status page",
				about: "It runs the checks every 15 minutes and serves the status page on this laptop only, at http://127.0.0.1:8088.",
			},
		}},
		{name: "killswitch", run: killSwitchMain, on: map[checks.Scope]page{
			onRouter: {
				line: "Match the LAN kill switch to the exit node setting",
				about: "With kill_switch on in the settings, LAN traffic is held back while an exit node is set and Tailscale is not " +
					"carrying it. This command adds or removes that rule to match the setting now. The service and the side switch run it by themselves.",
			},
		}},
		{name: "failtest", run: func(args []string, stdout, stderr io.Writer) int {
			return failtestMain(args, os.Stdin, stdout, stderr)
		}, on: map[checks.Scope]page{
			onRouter: {
				line: "Stop Tailscale briefly and watch for leaks",
				about: "It stops Tailscale the way a reconnect of the uplink does, watches the router's connections for leaks, and starts it " +
					"again. For that long, devices on the LAN have no internet, or unprotected internet if the kill switch does not hold. Never scheduled: it runs only when you run it.",
			},
		}},
		{name: "demo", run: demoMain, on: everywhere(page{
			line:  "Open the status page with made-up data",
			about: "It serves the status page of an invented travel router on this machine, to see it without owning one. Nothing is checked and nothing is contacted.",
		})},
		{name: "version", run: versionMain, on: everywhere(page{line: "Print the version"})},
		{name: "help", run: helpMain, on: everywhere(page{
			line: "Explain a command, a topic or a headline",
			about: `"transmog help" lists the commands and topics. Give it the name of one, or the name of a headline, such as the one a result ends with. ` +
				`The other way round works too: "transmog run help" shows what "transmog help run" shows.`,
			examples: [][2]string{
				{"transmog help run", "A command and its options"},
				{"transmog help headlines", "A topic"},
				{"transmog help untunneled", "A headline"},
			},
		})},
	}
}

// headlineEntry is the help page of one headline.
type headlineEntry struct {
	status               checks.Status
	means, todo, decides string
}

// headlineBook is the headlines of one place. A laptop behind the router
// has the router's.
func headlineBook(here checks.Scope) map[string]headlineEntry {
	if platform.ComputerMode && here == onComputer {
		return computerHeadlines()
	}
	return routerHeadlines
}

// headlinesNote ends the legend of `transmog help headlines`: the
// headlines that are not always the color they are listed under.
var headlinesNote = map[checks.Scope]string{
	onComputer: `("untunneled" too, when a tunnel must be up)`,
	onRouter:   `("no-tunnel" and "direct" too, when a check failed)`,
	onClient:   `("no-tunnel" and "direct" too, when a check failed)`,
}

// computerHeadlines is the headlines of a computer judged on its own. It
// is a function, as computerChecks is, so that a build without that mode
// (platform.ComputerMode) leaves its text out.
func computerHeadlines() map[string]headlineEntry {
	return map[string]headlineEntry{
		"protected": {checks.Pass,
			`Traffic that follows this computer's default route goes into a tunnel and comes out at an address you approved. Services that do not belong together agreed on that address, over TCP and over UDP. IPv6 has no route, or comes out at an approved address too.`,
			`Nothing. Two things it does not cover, because transmog cannot see them from here: apps set to bypass the VPN, and what happens if the tunnel drops.`,
			`"Default route" must lead into a tunnel, and "Public IP", "Public IP for UDP", "IPv6" and "DNS resolver" must all pass.`},
		"warnings": {checks.Warn,
			`The route and the exit address are proven, as for "Protected", but one row could not prove its part. Most often that is the DNS resolver: one you have not approved answered.`,
			`Look at the rows marked !. If the DNS resolver shown is yours, run "transmog setup" and approve it. For anything else, "transmog run -v" shows the row in full.`,
			`Any row about protection that is marked !. The clock, ad blocking and speed never change the headline.`},
		"no-tunnel-here": {checks.Pass,
			`This computer sends its traffic straight out, and nothing in your settings says it should do otherwise. transmog looked only at this computer, so this claims nothing either way: a router on the way may still send everything into a tunnel.`,
			`If you use a VPN on this computer, turn it on and run "transmog setup". If a travel router does the tunneling, run transmog on that router, or name it in this computer's settings (router_lan_ip), and transmog checks that network instead. To make a missing tunnel a failure, set expected_egress to "home".`,
			`"Default route", and that no exit address is approved in your settings.`},
		"untunneled": {checks.Warn,
			`This computer sends its traffic straight out through Wi-Fi or a cable, not into a VPN or exit node. The network you are on, and its provider, can see which sites you reach.`,
			`Turn your VPN or exit node on, then run "transmog run" again. If you turned it off on purpose, nothing: this is what to expect.`,
			`"Default route". It reads this computer's own routing table, and nothing is sent over the network for it. Amber when an exit address is approved; red when your settings say a tunnel must be up (expected_egress is "home").`},
		"exit-unpinned": {checks.Warn,
			`Your traffic goes into a tunnel, but you have not approved an address for it to come out at. Any tunnel would look the same, one you did not set up included, so it is not called protected.`,
			`Run "transmog setup" while your VPN or exit node is on. It shows where your traffic comes out and asks whether to approve that address. You do not have to know the address yourself.`,
			`"Public IP", and that no exit address is approved in your settings (exit_ips).`},
		"exit-unapproved": {checks.Fail,
			`Your traffic goes into a tunnel but comes out at an address you did not approve. VPN providers move people between exits, so this is often harmless. It is also what a tunnel that is not yours looks like.`,
			`If the address shown is your VPN's, run "transmog setup" and approve it too. A range (203.0.113.0/24) survives the next move. If you do not recognize it, check which VPN is on.`,
			`"Public IP": two services agreed on an address outside exit_ips.`},
		"ipv6-unapproved": {checks.Fail,
			`IPv4 goes into the tunnel, but IPv6 comes out at an address you did not approve. Either your VPN carries IPv6 and that address is its own, or IPv6 goes around the tunnel, which shows sites and the network your real address. Going around is red before setup too.`,
			`The "IPv6" row says which. Around the tunnel: turn IPv6 off for this network, or use a VPN that carries it. Through the tunnel: run "transmog setup" and approve the address.`,
			`"IPv6".`},
		"route-unknown": {checks.Warn,
			`transmog calls an interface a tunnel only when the system itself says it is one. Your default route leaves through one it cannot classify, or part of the internet goes one way and part another (the routing table says so, or a service transmog asked was reached outside the tunnel), so it does not guess.`,
			`If your VPN carries only some apps or addresses (a split tunnel), set it to carry everything. Otherwise nothing to run: on macOS the tunnels it knows are named utun and ipsec; on Linux they are WireGuard and tun devices. An interface named ppp and a Linux tap device are never classified, because a plain internet line or a virtual machine's network uses them too. Windows is not classified yet.`,
			`"Default route".`},
		"other-vpn": {checks.Warn,
			`Your settings say no tunnel should carry this computer's traffic, but the default route leads into one.`,
			`Turn that VPN off. Or take expected_egress out of your settings (or drop --expect), and transmog judges the tunnel it finds.`,
			`"Default route", with expected_egress or --expect set to "none" or "direct".`},
		"unproven": {checks.Warn,
			`Your traffic goes into a tunnel, but the services transmog asked did not settle on one address: too few answered, or they disagreed. Without two that agree, where it comes out is not proven.`,
			`Run "transmog run" again in a moment. If it stays, "transmog run -v" shows what each service said. Addresses that differ mean traffic is leaving by more than one path.`,
			`"Public IP".`},
		"failing": {checks.Fail,
			`A row about protection failed that has no headline of its own, for example UDP coming out somewhere TCP does not.`,
			`"transmog run -v" shows each failing row in full, with what it expected.`,
			`Any row about protection that is marked with a cross.`},
		"portal": {checks.Warn,
			`The network answers in place of other sites, which is what a Wi-Fi login page does. Until you log in nothing gets through, so nothing can be checked.`,
			`Open any http:// page in a browser to get the login screen. A VPN may have to be off while you log in. Then run "transmog run" again.`,
			`"Wi-Fi login page".`},
		"offline": {checks.Warn,
			`Nothing on the internet answered, so there is nothing to judge.`,
			`Get this computer online, then run "transmog run" again.`,
			`"Wi-Fi login page", which asks two well-known services.`},
		"tunnel-no-internet": {checks.Warn,
			`The default route leads into a tunnel, and nothing answers through it. The tunnel is down, or the network underneath has no internet or wants a login.`,
			`Turn the VPN off and on again. If the network wants a login, log in while the VPN is off.`,
			`"Wi-Fi login page".`},
	}
}

var routerHeadlines = map[string]headlineEntry{
	"protected": {checks.Pass,
		`A finished run proved that the router's own traffic exits at home, and saw no traffic from the LAN leaving outside the tunnel.`,
		`Nothing.`,
		`egress-ipv4 must confirm the home address under the home profile, and no check about protection may fail or warn.`},
	"warnings": {checks.Warn,
		`Traffic exits at home, but a check about protection could not prove its part.`,
		`The sentence under the headline names the checks. "transmog run -v" shows each in full.`,
		`Any warning from a check about protection. Health checks (a service down, the home server asleep, speed) never change the headline.`},
	"no-tunnel": {checks.Pass,
		`No tunnel is set up, so traffic exits through the upstream network, which can see where it goes. The router's own security settings are still checked, and decide the color.`,
		`Nothing, if that is what you want. For a tunnel home, set up a Tailscale exit node or a WireGuard client: docs/configuration.md.`,
		`The mode: no tunnel was found, and the settings describe none.`},
	"direct": {checks.Warn,
		`A tunnel exists but is off, so traffic exits through the upstream network without it.`,
		`Move the side switch away from the dot, or turn the exit node (or the WireGuard client) on in the router's settings.`,
		`The router's exit node setting, which the side switch writes.`},
	"other-vpn": {checks.Warn,
		`The router sends LAN traffic into a VPN that transmog does not check, so where that traffic exits and whether any of it leaks are not verified.`,
		`Nothing to fix. transmog verifies a Tailscale exit node, or a WireGuard client that carries all IPv4.`,
		`The routing tables: LAN traffic goes into a tunnel that is neither.`},
	"leak": {checks.Fail,
		`A device on the LAN has traffic leaving outside the tunnel now, while everything should go home.`,
		`lan-leak names the connections ("transmog run -v", or the status page). If it began when the tunnel dropped, the kill switch (kill_switch) is what holds traffic back during an outage.`,
		`lan-leak.`},
	"failing": {checks.Fail,
		`A check about protection failed that has no headline of its own.`,
		`The sentence under the headline names the checks. "transmog run -v" shows each in full.`,
		`Any failed check about protection.`},
	"portal": {checks.Warn,
		`The upstream network wants a login before it lets anything through.`,
		`The sentence under the headline says how for your setup. Usually: flip the switch toward the dot, open any http:// page on a device, log in, and flip it back.`,
		`captive-portal.`},
	"offline": {checks.Warn,
		`Nothing answers through the router's uplink.`,
		`Check the upstream network. The checks resume by themselves.`,
		`captive-portal.`},
	"tunnel-no-internet": {checks.Warn,
		`Nothing answers through the WireGuard tunnel, which on this router carries the router's own traffic too.`,
		`The wireguard check shows the last handshake. If the upstream network wants a login, turn the WireGuard client off, log in, and turn it back on.`,
		`captive-portal.`},
	"off-router": {checks.Warn,
		`This laptop's gateway is another router, so the results describe that network, not the travel setup.`,
		`Join the travel router's network. If this laptop is not behind a travel router at all, take router_lan_ip and router_mac out of its settings, and transmog judges the laptop on its own.`,
		`on-router.`},
	"no-profile": {checks.Warn,
		`transmog cannot tell whether traffic should exit at home or directly. A laptop cannot read the router's exit node setting.`,
		`Set expected_egress in the settings, or pass --expect.`,
		`The mode.`},
	"no-home-ip": {checks.Warn,
		`Traffic should exit at home, but the home IP is not set, so the public IP has nothing to be compared with.`,
		`Set home_ip. Settings on the status page offers the address it detected.`,
		`egress-ipv4.`},
	"unproven": {checks.Warn,
		`Traffic should exit at home, but two independent services did not agree on the public IP.`,
		`Run again in a moment. "transmog run -v" shows what each service said.`,
		`egress-ipv4.`},
}

// checkEntry is the help for one row of a computer's result.
type checkEntry struct{ id, what, notProven string }

// computerChecks are the rows of a computer's result, in order.
func computerChecks() []checkEntry {
	return []checkEntry{
		{"captive-portal",
			`Asks two well-known services, Apple's and Google's, a question with a known answer, over plain HTTP. A login page answers in their place.`,
			`that no login page is waiting while a VPN is on: from inside a tunnel it cannot see the network underneath.`},
		{checks.TunnelRouteID,
			`Reads this computer's routing table to see whether traffic for the internet goes into a VPN tunnel. Nothing is sent over the network for it.`,
			`that every app follows the default route (an app can be set to bypass a VPN), or what happens if the tunnel drops.`},
		{"egress-ipv4",
			`Asks three services which address your traffic arrives from. Two must agree, and it must be an address you approved.`,
			`anything about traffic that does not follow the default route.`},
		{"egress-udp",
			`The same question over UDP, which video calls and much of the web use, asked of three other services.`,
			``},
		{"egress-ipv6",
			`Makes sure IPv6 cannot go around the tunnel: it has no route, or it comes out at an approved address.`,
			`that it stays that way: a network that hands out IPv6 later changes the answer.`},
		{"dns-resolver",
			`Looks up a name whose answer is the address of the resolver that asked. That is who answers DNS for this computer, on the far end. A resolver that uses IPv4 and IPv6 answers with an address of each, and each must be approved.`,
			`that lookups reach it privately, or what a browser with its own encrypted DNS does.`},
		{"dns-sinkhole",
			`Only with dns.expect_filtered. Looks up known ad domains: your DNS should block them while an ordinary name still resolves.`,
			``},
		{"private-relay",
			`Only with dns.expect_filtered. Checks that your DNS blocks iCloud Private Relay's two names, which is how a network opts out of it. It tests the DNS, not this Mac's own Private Relay setting.`,
			``},
		{"clock",
			`Compares this clock with the time the services report. A wrong clock breaks HTTPS and VPNs. It never changes the headline.`,
			``},
		{checks.SpeedID,
			`Only with --speed. Measures download, upload and latency, using 50 to 150 MB. It never changes the headline.`,
			``},
	}
}

// routerCheckOrder is every check of the router and the laptop behind it,
// in the order the status page groups them.
var routerCheckOrder = []string{
	"captive-portal", "clock", "on-router", "client-tunnel", "egress-ipv4", "egress-udp", "egress-ipv6",
	"fail-closed", "lan-leak", "leak-watch", "wireguard", "dns-path", "dns-resolver", "dns-sinkhole", "private-relay",
	"dns-reliability", "dns-adguard", "plex-direct", "nas-ping", "plex-identity", "acl-blocked", "tailscale-key",
	"tailnet-routes", "wan-exposure", "wan-identity", "remote-access", "wifi-security", "firmware", "speed",
}

func settingsIntro(here checks.Scope) string {
	own, err := paths.System().UserConfig()
	if err != nil {
		own = paths.LocalConfig
	}
	switch here {
	case onRouter:
		return `The router's settings are one file, ` + paths.RouterConfig + `. "transmog setup" writes it and Settings on the status page edits it. Every line is optional.`
	case onClient:
		return `This laptop's settings are one file: ` + paths.LocalConfig + ` in the folder you run transmog from, or ` + shown(own) + `. It is usually a copy of the router's. Every line is optional.`
	}
	return `Your settings are one file, ` + shown(own) + `. "transmog setup" writes the two lines most people need, and "transmog config" shows what is in it. The rest is for editing by hand. Every line is optional.`
}

// settingsExample is a small file: a computer's (true) or a router's.
var settingsExample = map[bool]string{
	true: `{
  "exit_ips": ["203.0.113.7", "2001:db8:1::/48"],
  "dns": { "resolver_cidrs": ["198.51.100.0/24"] }
}`,
	false: `{
  "home_ip": "203.0.113.10",
  "exit_node": { "host": "100.64.0.1" },
  "nas": { "host": "100.64.0.10" }
}`,
}

type settingsGroup struct {
	title string
	rows  [][2]string
}

// settingsGroups explains every line of the settings file, the ones that
// matter here first. A test fails when a setting is missing from it.
func settingsGroups(here checks.Scope) []settingsGroup {
	expect := settingsGroup{"What should be true", [][2]string{
		{"exit_ips", `Where your traffic may come out: addresses or ranges, IPv4 or IPv6, as numbers and never as names. On a computer, setup's first question writes it.`},
		{"home_ip", `Your home's public IPv4 address. On the router, traffic must exit there. On a computer it counts as one more approved exit.`},
		{"home_ipv6_prefix", `The same for IPv6: a range, like 2001:db8:1::/48.`},
		{"expected_egress", `"home": a tunnel must be up, and a missing one is a failure. "none" or "direct": no tunnel should carry traffic. Left out, transmog works it out on every run.`},
	}}
	dns := settingsGroup{"DNS", [][2]string{
		{"dns.resolver_cidrs", `The ranges of the DNS resolvers you approved. On a computer, setup's second question writes it.`},
		{"dns.expect_filtered", `true adds the "Ad blocking" and "iCloud Private Relay" rows on a computer. The router always has them.`},
		{"dns.ad_domains", `Names that your ad blocking must block.`},
		{"dns.control_domain", `A name that must still resolve, to show DNS works at all.`},
	}}
	asked := settingsGroup{"Who is asked", [][2]string{
		{"egress.observers_v4", `The services asked for your public address, over IPv4.`},
		{"egress.observers_v6", `The same, over IPv6. "transmog help privacy" lists them.`},
		{"speed.url", `The server "run --speed" measures against.`},
		{"speed.min_4k_mbps", `The download speed the speed row calls enough for 4K video.`},
		{"speed.min_1080p_mbps", `And for 1080p.`},
	}}
	behind := settingsGroup{"Behind a travel router", [][2]string{
		{"router_lan_ip", `The router's LAN address. On a laptop this line, or router_mac, is what says "this laptop sits behind a travel router": transmog then checks that network, not the laptop on its own.`},
		{"router_mac", `The router's MAC address, so that another router at the same address is not taken for it.`},
	}}
	router := settingsGroup{"The travel router's own", [][2]string{
		{"exit_node.host", `The tailnet address of the exit node at home.`},
		{"exit_node.blocked_ports", `Ports on it that your Tailscale access rules must block.`},
		{"nas.host", `The tailnet address of a home server that runs Plex. Reaching it proves the path goes home.`},
		{"nas.plex_port", `Its Plex port.`},
		{"nas.plex_machine_id", `Its Plex identity, pinned so that nothing else can pass for it.`},
		{"nas.blocked_ports", `Ports on it that must be blocked.`},
		{"acl.blocked", `More address:port pairs on your tailnet that must be blocked.`},
		{"tailnet_routes", `Home networks a tailnet device shares as a subnet router.`},
		{"services", `Your own gear to check: a name, a host and how to probe it.`},
		{"dns.resolver_ptr_suffixes", `Reverse names that mark a resolver as yours.`},
		{"kill_switch", `true holds LAN traffic back while the tunnel is down. It cuts all internet during an outage, so it is off unless you turn it on.`},
		{"page.mask_ips", `true hides public addresses on the status page from people who are not signed in.`},
	}}
	if here == onComputer {
		// A computer of its own has no use for the router's settings: they
		// are named in the closing line, and listed in full on the router.
		return []settingsGroup{expect, dns, asked, behind}
	}
	return []settingsGroup{expect, behind, router, dns, asked}
}

// settingsClose ends `transmog help settings`.
var settingsClose = map[checks.Scope]string{
	onComputer: `A line that is left out takes its default. A misspelled line is an error, never ignored. The settings of the travel router itself (exit_node, nas, kill_switch and others) are in docs/configuration.md, with every default.`,
	onRouter:   `A line that is left out takes its default. A misspelled line is an error, never ignored. docs/configuration.md has every setting with its default.`,
	onClient:   `A line that is left out takes its default. A misspelled line is an error, never ignored. docs/configuration.md has every setting with its default.`,
}

// privacyClose ends `transmog help privacy`.
var privacyClose = map[checks.Scope]string{
	onComputer: `Each of them learns your public address and the time, as any site you visit does. Your settings choose who is asked: egress.observers_v4, egress.observers_v6 and speed.url. Nothing is saved unless you pass --out. docs/privacy.md has the full list.`,
	onRouter:   `On the router transmog also probes your own gear over the tailnet, and the router itself, and nothing else: never the upstream network. docs/privacy.md lists every request, and what is stored.`,
	onClient:   `From a laptop transmog also asks the travel router, and your own gear over the tailnet, and nothing else: never the upstream network. docs/privacy.md lists every request, and what is stored.`,
}
