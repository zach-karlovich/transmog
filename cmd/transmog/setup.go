package main

// `transmog setup` writes the router's config without hand-editing JSON.
// It runs on the router, discovers what the router already knows (LAN
// address and MAC, and with Tailscale: the exit node, the home IP while the
// exit node is on, the NAS by asking tailnet devices for Plex's identity)
// and asks only to confirm. With --yes it asks nothing and takes what it
// found. An existing config is the starting point: its values are the
// defaults and anything setup does not manage (blocked ports, DNS lists)
// is kept as is. Empty answers are left out, so the file stays minimal and
// everything not in it is detected or defaulted. The result must load
// cleanly before it replaces the file.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/paths"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// observerTimeout bounds one public IP observer request.
const observerTimeout = 5 * time.Second

func setupMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("setup")
	fs.String("config", "", "`file` Settings file to create or update (default "+shown(setupFile())+")")
	yes := fs.Bool("yes", false, "On the router: ask nothing, and take every value that was found")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	file, explicit := setupFile(), fs.given("config")
	if explicit {
		file = fs.Lookup("config").Value.String()
	}
	if platform.IsRouter() {
		return routerSetup(&file, yes, stdin, stdout, stderr)
	}

	// Off the router, setup is for a computer judged on its own.
	if !platform.ComputerMode {
		fmt.Fprintln(stderr, "transmog setup: runs on the router (ssh root@<router> transmog setup)")
		return exitUsage
	}
	if *yes {
		return mistake(stderr, "setup", "--yes works on the router only. On a computer, setup asks before it approves anything.")
	}
	if cfg, found, _, err := config.Load(file); err == nil && found && cfg.NamesRouter() {
		fmt.Fprintf(stderr, "transmog setup: the settings here (%s) name a travel router, so transmog checks that router's network from this laptop.\n"+
			"The router's own setup runs on the router: ssh root@<router> transmog setup\n", shown(file))
		return exitUsage
	}
	if !atKeyboard(stdin, stdout) {
		fmt.Fprintln(stderr, "transmog setup: setup asks questions, so it needs a person at a terminal.")
		return exitUsage
	}
	saved, code := computerSetup(file, bufio.NewReader(stdin), stdout, stderr)
	if code != exitOK || !saved {
		return code
	}
	fmt.Fprintf(stdout, "\n%sChecking again with these settings ...\n", helpPad)
	return checkNow(options{configPath: file, explicitConfig: explicit}, stdout, stderr)
}

// setupFile is the settings file setup writes when --config names none:
// the router's installed file on the router, and elsewhere the file a run
// reads here.
func setupFile() string {
	if platform.IsRouter() {
		return paths.RouterConfig
	}
	return defaultConfigPath()
}

// routerSetup is setup on the router.
func routerSetup(path *string, yes *bool, stdin io.Reader, stdout, stderr io.Writer) int {
	doc := map[string]any{}
	if raw, err := os.ReadFile(*path); err == nil {
		if len(bytes.TrimSpace(raw)) == 0 {
			raw = []byte("{}") // an empty file is an empty config
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			fmt.Fprintf(stderr, "setup: %s is not valid JSON (%v); fix or move it first\n", *path, err)
			return exitUsage
		}
		fmt.Fprintf(stdout, "Updating %s. Press Enter to keep a value, or type a new one.\n\n", *path)
	} else {
		fmt.Fprintf(stdout, "Creating %s. Press Enter to accept a value, or type a new one.\n\n", *path)
	}

	in := bufio.NewReader(stdin)
	ask := func(label, def, why string) string {
		if why != "" {
			fmt.Fprintf(stdout, "  (%s)\n", why)
		}
		if *yes {
			fmt.Fprintf(stdout, "%s: %s\n", label, orNone(def))
			return def
		}
		fmt.Fprintf(stdout, "%s [%s]: ", label, orNone(def))
		line, _ := in.ReadString('\n')
		switch line = strings.TrimSpace(line); line {
		case "":
			return def
		case "-":
			return "" // clear
		}
		return line
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	d := discover(ctx, plexPort(doc))

	// The router itself. Its LAN address is detected on every start, so it
	// is only written when it differs from what detection finds.
	lan := ask("Router LAN address", pick(str(doc, "router_lan_ip"), d.lanIP), "the address LAN devices use as their gateway")
	if lan == d.lanIP {
		lan = ""
	}
	set(doc, lan, "router_lan_ip")
	set(doc, ask("Router MAC", pick(str(doc, "router_mac"), d.lanMAC), "lets a laptop prove its gateway is this router"), "router_mac")

	if d.noTailscale {
		// Nothing to discover or prove over a tailnet: the tunnel checks
		// skip until Tailscale is set up, and setup can run again then.
		fmt.Fprintln(stdout, "\nTailscale is not installed, so there is no tunnel to set up; the tunnel checks will skip.")
	} else {
		// The exit node and home. expected_egress stays as it is: empty
		// (auto) follows the router's exit node setting.
		set(doc, ask("Exit node (tailnet IP)", pick(str(doc, "exit_node", "host"), d.exitNode), d.exitNote), "exit_node", "host")
		set(doc, ask("Home public IP", pick(str(doc, "home_ip"), d.homeIP), d.homeNote), "home_ip")

		// The NAS, optional.
		nas := ask("NAS with Plex (tailnet IP, - for none)", pick(str(doc, "nas", "host"), d.nas), d.nasNote)
		set(doc, nas, "nas", "host")
		if nas != "" {
			id := pick(str(doc, "nas", "plex_machine_id"), d.plexID)
			if nas != d.nas && nas != str(doc, "nas", "host") {
				id = "" // a different NAS than the one discovered
			}
			set(doc, ask("Plex machine ID", id, "proves probes reach your NAS, not a lookalike"), "nas", "plex_machine_id")
		} else {
			deleteKey(doc, "nas")
		}
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return exitFail
	}
	tmp := *path + ".new"
	if err := os.MkdirAll(dirOf(*path), 0o700); err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return exitFail
	}
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return exitFail
	}
	if _, _, _, err := config.Load(tmp); err != nil {
		os.Remove(tmp)
		fmt.Fprintf(stderr, "\nsetup: that config would not load, nothing was changed:\n%v\n", err)
		return exitUsage
	}
	if _, err := os.Stat(*path); err == nil {
		_ = os.Rename(*path, *path+".bak")
	}
	if err := os.Rename(tmp, *path); err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return exitFail
	}
	fmt.Fprintf(stdout, "\nSaved %s", *path)
	if _, err := os.Stat(*path + ".bak"); err == nil {
		fmt.Fprintf(stdout, " (previous version: %s.bak)", *path)
	}
	fmt.Fprintln(stdout, ".\nApply it with: /etc/init.d/transmog restart")
	return exitOK
}

// plexPort is nas.plex_port from the existing config, else Plex's default.
func plexPort(doc map[string]any) uint16 {
	if nas, ok := doc["nas"].(map[string]any); ok {
		if p, ok := nas["plex_port"].(float64); ok && p >= 1 && p <= 65535 {
			return uint16(p)
		}
	}
	return 32400
}

// discovered holds what setup found, with a note for each guess.
type discovered struct {
	lanIP, lanMAC        string
	noTailscale          bool // tailscaled is not installed
	exitNode, exitNote   string
	homeIP, homeNote     string
	nas, plexID, nasNote string
}

func discover(ctx context.Context, plexPort uint16) discovered {
	var d discovered
	if a, _, err := platform.RouterLANAddr(); err == nil {
		d.lanIP = a.String()
	}
	if ifc, err := net.InterfaceByName(platform.LANBridge); err == nil {
		d.lanMAC = ifc.HardwareAddr.String()
	}

	ts := platform.ReadTailscale(ctx, platform.TailscaleSocket)
	if ts.Absent {
		d.noTailscale = true
		return d
	}
	st, peers := ts.Status, ts.Peers
	intent, intentErr := platform.ReadExitNodeIntent()
	switch {
	case intentErr == nil && intent.ExitNode.IsValid():
		d.exitNode, d.exitNote = intent.ExitNode.String(), "the exit node set in the GL UI"+peerName(peers, intent.ExitNode)
	default:
		var offers []platform.TailscalePeer
		for _, p := range peers {
			if p.ExitNodeOption {
				offers = append(offers, p)
			}
		}
		if len(offers) == 1 && len(offers[0].Addrs) > 0 {
			d.exitNode = offers[0].Addrs[0].String()
			d.exitNote = "the only tailnet device offering an exit node: " + offers[0].HostName
		} else {
			d.exitNote = fmt.Sprintf("%d tailnet devices offer an exit node; enter the one at home", len(offers))
		}
	}

	switch {
	case !ts.Running():
		d.homeNote = "Tailscale is not running, so it cannot be measured; enter it, or leave empty for now"
	case len(st.ExitNode) == 0:
		d.homeNote = "no exit node in use, so it cannot be measured; flip the switch away from the dot and run setup again"
	default:
		round := &checks.ObserverRound{Client: checks.NewHTTPClient("tcp4", observerTimeout), Observers: defaultObservers()}
		if ip, err := round.Consensus(ctx); err == nil {
			d.homeIP, d.homeNote = ip.String(), "measured now through the exit node"
		} else {
			d.homeNote = "could not be measured (" + err.Error() + ")"
		}
	}

	d.nas, d.plexID, d.nasNote = findPlex(ctx, peers, plexPort)
	return d
}

// findPlex asks every online tailnet device for Plex's identity on port;
// only our own tailnet is probed, one request each.
func findPlex(ctx context.Context, peers []platform.TailscalePeer, port uint16) (addr, id, note string) {
	type hit struct {
		addr netip.Addr
		name string
		id   string
	}
	var (
		mu   sync.Mutex
		hits []hit
		wg   sync.WaitGroup
	)
	client := checks.NewHTTPClient("tcp4", agent.PlexTimeout)
	for _, p := range peers {
		if !p.Online {
			continue
		}
		for _, a := range p.Addrs {
			if !a.Is4() || !config.IsTailnet(a) {
				continue
			}
			wg.Add(1)
			go func(a netip.Addr, name string) {
				defer wg.Done()
				if id, err := checks.PlexMachineID(ctx, client, netip.AddrPortFrom(a, port)); err == nil && id != "" {
					mu.Lock()
					hits = append(hits, hit{a, name, id})
					mu.Unlock()
				}
			}(a, p.HostName)
			break
		}
	}
	wg.Wait()
	switch len(hits) {
	case 0:
		return "", "", "no tailnet device answered as Plex; enter - if there is no NAS"
	case 1:
		return hits[0].addr.String(), hits[0].id, "Plex answered on " + hits[0].name
	}
	var names []string
	for _, h := range hits {
		names = append(names, h.name+" "+h.addr.String())
	}
	return "", "", "several Plex servers answered (" + strings.Join(names, ", ") + "); enter the NAS"
}

func peerName(peers []platform.TailscalePeer, a netip.Addr) string {
	for _, p := range peers {
		for _, x := range p.Addrs {
			if x == a {
				return " (" + p.HostName + ")"
			}
		}
	}
	return ""
}

// defaultObservers are the built-in IPv4 observers.
func defaultObservers() []config.Observer { return config.Default().Egress.ObserversV4 }

// ---- small JSON map helpers --------------------------------------------

func str(doc map[string]any, keys ...string) string {
	var cur any = doc
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[k]
	}
	s, _ := cur.(string)
	return s
}

// set writes value at keys, creating objects on the way. An empty value
// removes the key instead (and an object it leaves empty), so the file only
// holds what was set.
func set(doc map[string]any, value string, keys ...string) {
	if value == "" {
		unset(doc, keys...)
		return
	}
	m := doc
	for _, k := range keys[:len(keys)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	m[keys[len(keys)-1]] = value
}

func unset(doc map[string]any, keys ...string) {
	if len(keys) == 1 {
		delete(doc, keys[0])
		return
	}
	if next, ok := doc[keys[0]].(map[string]any); ok {
		unset(next, keys[1:]...)
		if len(next) == 0 {
			delete(doc, keys[0])
		}
	}
}

func deleteKey(doc map[string]any, key string) { delete(doc, key) }

func pick(existing, found string) string {
	if existing != "" {
		return existing
	}
	return found
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func dirOf(path string) string {
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		return path[:i]
	}
	return "."
}
