package main

// `transmog failtest` proves fail-closed with real traffic instead of a
// model. It stops Tailscale the way GL does on every WAN reconnect (a clean
// stop: tailscaled removes its routes and ip rules), leaves the exit node
// setting in place, watches for a while, then starts Tailscale again.
//
// While it is down, it samples the live routing decision for LAN traffic and
// the connection table every second. A LAN flow masqueraded out of the WAN
// during the window is a leak. Existing connections keep counting packets as
// devices retry, even when every packet is then dropped, so a moving count
// with nothing via the WAN is the positive control: traffic tried and was
// held. Browse on a LAN device during the test.
//
// Opt-in and never scheduled: for the length of the test, LAN devices have
// no internet (if fail-closed holds) or unprotected internet (if not).

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/paths"
	"github.com/zach-karlovich/transmog/internal/platform"
)

func failtestMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		configPath string
		seconds    int
		yes        bool
	)
	fs := flag.NewFlagSet("failtest", flag.ContinueOnError)
	fs.StringVar(&configPath, "config", paths.RouterConfig, "path to the config file")
	fs.IntVar(&seconds, "seconds", 20, "how long to keep Tailscale down (5 to 120)")
	fs.BoolVar(&yes, "yes", false, "do not ask for confirmation")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	if seconds < 5 || seconds > 120 {
		fmt.Fprintln(stderr, "--seconds: 5 to 120")
		return exitUsage
	}
	if !platform.IsRouter() || os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "failtest: runs on the router, as root")
		return exitUsage
	}
	cfg, _, _, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error:\n%v\n", err)
		return exitUsage
	}

	// Only meaningful, and only safe to undo, when home is the intent and
	// Tailscale is up with that exit node.
	ctx := context.Background()
	intent, err := platform.ReadExitNodeIntent()
	if err != nil || !intent.Enabled || !intent.ExitNode.IsValid() {
		fmt.Fprintln(stderr, "failtest: no exit node is set on the router (flip the switch away from the dot first)")
		return exitUsage
	}
	st, err := platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket)
	if err != nil || !st.Running() || len(st.ExitNode) == 0 {
		fmt.Fprintln(stderr, "failtest: Tailscale is not up with an exit node; nothing to test")
		return exitUsage
	}

	net := agent.New(checks.ScopeRouter, version).Network(cfg)
	lans := checks.LANInterfaces(net)
	wan := checks.WANAddrs(net)
	if len(lans) == 0 || len(wan) == 0 {
		fmt.Fprintln(stderr, "failtest: cannot tell the LAN from the WAN")
		return exitFail
	}

	fmt.Fprintf(stdout, "This stops Tailscale for %ds. LAN devices lose internet (fail-closed) or reach it\n", seconds)
	fmt.Fprintf(stdout, "unprotected through %s (fail-open). Browse on a LAN device during the test.\n", net.Gateway.Interface)
	if !yes {
		fmt.Fprint(stdout, "Continue? [y/N] ")
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		if strings.ToLower(strings.TrimSpace(line)) != "y" {
			fmt.Fprintln(stdout, "cancelled")
			return exitOK
		}
	}

	// From here on, Tailscale is always restarted, even on Ctrl-C.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)

	start := time.Now()
	fmt.Fprintln(stdout, "stopping Tailscale")
	if err := platform.SetTailscaleRunning(ctx, platform.TailscaleSocket, false); err != nil {
		fmt.Fprintln(stderr, "failtest: could not stop Tailscale:", err)
		return exitFail
	}
	restored := false
	restore := func() {
		if restored {
			return
		}
		restored = true
		fmt.Fprintln(stdout, "starting Tailscale")
		rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := platform.SetTailscaleRunning(rctx, platform.TailscaleSocket, true); err != nil {
			fmt.Fprintln(stderr, "failtest: COULD NOT RESTART TAILSCALE:", err)
			fmt.Fprintln(stderr, "  run `tailscale up`, or flip the switch toward the dot and back")
		}
	}
	defer restore()

	// Wait for tailscaled to take its rules down, as it does on a restart.
	down := false
	for i := 0; i < 20; i++ {
		if pol, err := platform.ReadPolicy(); err == nil && !hasTailscaleRoute(pol) {
			down = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !down {
		fmt.Fprintln(stdout, "Tailscale kept its rules in place; inconclusive")
		return exitFail
	}
	fmt.Fprintf(stdout, "Tailscale's rules are gone after %.1fs; watching for %ds\n", time.Since(start).Seconds(), seconds)

	var leaks, routeLeaks []string
	var active, samples int
	var routes checks.LANRouting
	prev, _ := platform.ReadConntrack()
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	interrupted := false
	for time.Now().Before(deadline) && !interrupted {
		select {
		case <-sig:
			interrupted = true
			continue
		case <-time.After(time.Second):
		}
		samples++
		if pol, err := platform.ReadPolicy(); err == nil {
			routes = checks.RouteLAN(pol, lans)
			routeLeaks = append(routeLeaks, routes.Leaks...)
		}
		cur, err := platform.ReadConntrack()
		if err != nil {
			continue
		}
		fr := checks.ClassifyFlows(prev, cur, lans, wan)
		active += fr.Active
		leaks = append(leaks, fr.Leaks...)
		prev = cur
		fmt.Fprintf(stdout, "  %2ds  LAN flows trying: %d, via WAN: %d\n", samples, fr.Active, len(fr.Leaks))
	}
	restore()

	// Wait for the tunnel to be back, so the router is left as it was.
	back := false
	for i := 0; i < 60; i++ {
		if pol, err := platform.ReadPolicy(); err == nil && hasTailscaleRoute(pol) {
			back = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}

	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "while Tailscale was down:")
	for _, h := range routes.Held {
		fmt.Fprintln(stdout, "  routing:", h)
	}
	for _, l := range routes.Leaks {
		fmt.Fprintln(stdout, "  routing:", l)
	}
	for _, l := range routes.Unmodeled {
		fmt.Fprintln(stdout, "  routing (a mark LAN traffic is not known to carry):", l)
	}
	if !back {
		fmt.Fprintln(stdout, "WARNING: Tailscale's routes are not back yet; check the status page")
	}
	switch {
	case len(leaks) > 0:
		fmt.Fprintf(stdout, "FAIL: %d LAN flows left via %s: %s\n", len(leaks), net.Gateway.Interface, strings.Join(uniq(leaks, 8), ", "))
		return exitFail
	case len(routeLeaks) > 0:
		fmt.Fprintln(stdout, "FAIL: LAN traffic was routed to the WAN (no flow caught, but the route was open)")
		return exitFail
	case interrupted:
		fmt.Fprintln(stdout, "interrupted: no leak seen before stopping")
		return exitFail
	}
	if active == 0 {
		fmt.Fprintln(stdout, "INCONCLUSIVE: no LAN traffic during the window; browse on a LAN device and run again")
		return exitFail
	}
	fmt.Fprintf(stdout, "PASS: fail-closed held for %ds (LAN devices kept trying, %d flow samples; none left via %s)\n", seconds, active, net.Gateway.Interface)
	return exitOK
}

// hasTailscaleRoute reports whether tailscaled's default route is installed.
func hasTailscaleRoute(p platform.Policy) bool {
	for _, rt := range p.Routes {
		if rt.Table == 52 && rt.Dst.Bits() == 0 && rt.Type == platform.RouteUnicast {
			return true
		}
	}
	return false
}

func uniq(xs []string, n int) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] && len(out) < n {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
