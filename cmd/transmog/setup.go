package main

// `transmog setup` writes the router's config without hand-editing JSON.
// It runs on the router, discovers what the router already knows (LAN
// address and MAC, the exit node, the home IP while the exit node is on,
// the NAS by asking tailnet devices for Plex's identity) and asks only to
// confirm. An existing config is the starting point: its values are the
// defaults and anything setup does not manage (blocked ports, DNS lists)
// is kept as is. The result must load cleanly before it replaces the file.

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

const lanBridge = "br-lan"

func setupMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "/etc/transmog/config.json", "config file to create or update")
	yes := fs.Bool("yes", false, "accept every discovered value without asking")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if !platform.IsRouter() {
		fmt.Fprintln(stderr, "setup: runs on the router (ssh root@<router> transmog setup)")
		return exitUsage
	}

	doc := map[string]any{}
	if raw, err := os.ReadFile(*path); err == nil {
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
	d := discover(ctx)

	// The router itself.
	set(doc, ask("Router LAN address", pick(str(doc, "router_lan_ip"), d.lanIP), "the address LAN devices use as their gateway"), "router_lan_ip")
	set(doc, ask("Router MAC", pick(str(doc, "router_mac"), d.lanMAC), "lets a laptop prove its gateway is this router"), "router_mac")

	// The exit node and home.
	set(doc, ask("Exit node (tailnet IP)", pick(str(doc, "exit_node", "host"), d.exitNode), d.exitNote), "exit_node", "host")
	set(doc, ask("Home public IP", pick(str(doc, "home_ip"), d.homeIP), d.homeNote), "home_ip")
	if str(doc, "expected_egress") == "" {
		set(doc, "home", "expected_egress")
	}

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

// discovered holds what setup found, with a note for each guess.
type discovered struct {
	lanIP, lanMAC        string
	exitNode, exitNote   string
	homeIP, homeNote     string
	nas, plexID, nasNote string
}

func discover(ctx context.Context) discovered {
	var d discovered
	if ifc, err := net.InterfaceByName(lanBridge); err == nil {
		d.lanMAC = ifc.HardwareAddr.String()
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
					d.lanIP = p.Addr().String()
					break
				}
			}
		}
	}

	st, stErr := platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
	peers, _ := platform.ReadTailscalePeers(ctx, platform.TailscaleSocket)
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
	case stErr != nil || !st.Running():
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

	d.nas, d.plexID, d.nasNote = findPlex(ctx, peers)
	return d
}

// findPlex asks every online tailnet device for Plex's identity; only our
// own tailnet is probed, one request each.
func findPlex(ctx context.Context, peers []platform.TailscalePeer) (addr, id, note string) {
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
	client := checks.NewHTTPClient("tcp4", plexTimeout)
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
				if id, err := checks.PlexMachineID(ctx, client, netip.AddrPortFrom(a, 32400)); err == nil && id != "" {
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

func set(doc map[string]any, value string, keys ...string) {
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
