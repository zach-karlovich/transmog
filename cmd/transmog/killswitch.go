package main

// The kill switch (opt-in, config kill_switch): while GL has an exit node
// set, LAN traffic that Tailscale's rules do not carry is dropped instead of
// leaving via the WAN. The cost is no internet at all while Tailscale is down
// or restarting, which looks like broken Wi-Fi, so it is off by default and
// the fail-closed and lan-leak checks report the exposure instead. When it is
// off, transmog removes any kill switch rule it finds.
//
// GL marks LAN packets 0x8000 and sends marked packets to the main table
// (rule 6000), so when tailscaled removes its rules (every restart, and GL
// restarts it on each WAN change) LAN traffic would otherwise leave through
// the hotel. A blackhole rule per LAN bridge at KillSwitchPriority sits
// between Tailscale's lookup (5270) and GL's policy (6000). The LAN itself
// and the WAN subnet keep working: GL routes those at priority 0.
//
// It follows GL's exit node setting, whoever changes it: the side switch
// (which also calls `transmog killswitch`), the GL UI (serve notices the
// config change), or a reboot (serve reconciles at start).

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// glTailscaleConfig is where GL keeps the exit node setting.
const glTailscaleConfig = "/etc/config/tailscale"

// killSwitchPlan is what reconciling will do.
type killSwitchPlan struct {
	want        bool
	add, remove []string // bridge names
	keep        []string
}

// planKillSwitch compares the rules in place with what the intent needs.
func planKillSwitch(want bool, bridges []string, pol platform.Policy) killSwitchPlan {
	have := map[string]bool{}
	for _, r := range pol.Rules {
		if r.Priority == checks.KillSwitchPriority && r.Action == platform.ActBlackhole && r.IIF != "" {
			have[r.IIF] = true
		}
	}
	p := killSwitchPlan{want: want}
	wanted := map[string]bool{}
	if want {
		for _, b := range bridges {
			wanted[b] = true
			if have[b] {
				p.keep = append(p.keep, b)
			} else {
				p.add = append(p.add, b)
			}
		}
	}
	for b := range have {
		if !wanted[b] {
			p.remove = append(p.remove, b)
		}
	}
	sort.Strings(p.remove)
	return p
}

// reconcileKillSwitch makes the rules match GL's exit node setting, or
// removes them when the kill switch is disabled. Rules are added before
// stale ones are removed, so there is never a gap.
func reconcileKillSwitch(enabled bool) (string, error) {
	want := false
	if enabled {
		intent, err := platform.ReadExitNodeIntent()
		if err != nil {
			return "", err
		}
		want = intent.Enabled && intent.ExitNode.IsValid()
	}
	pol, err := platform.ReadPolicy()
	if err != nil {
		return "", err
	}
	p := planKillSwitch(want, lanBridges(), pol)
	add := func(b string) error { return platform.AddBlackholeRule(checks.KillSwitchPriority, b) }
	del := func(b string) error { return platform.DeleteBlackholeRule(checks.KillSwitchPriority, b) }
	if err := applyKillSwitch(p, add, del); err != nil {
		return "", err
	}
	on := append(append([]string{}, p.keep...), p.add...)
	sort.Strings(on)
	switch {
	case !enabled:
		return "disabled (kill_switch is false)" + changed(p), nil
	case !p.want:
		return "off (no exit node set)" + changed(p), nil
	case len(on) == 0:
		return "", fmt.Errorf("exit node set but no LAN bridge found")
	}
	return "on for " + strings.Join(on, ", ") + changed(p), nil
}

// applyKillSwitch carries out a plan: every addition first, then the
// removals, so a bridge that must stay closed is never open in between. An
// addition that fails stops everything, leaving the stale rules in place
// (closed is the safe side).
func applyKillSwitch(p killSwitchPlan, add, del func(bridge string) error) error {
	for _, b := range p.add {
		if err := add(b); err != nil {
			return fmt.Errorf("add kill switch for %s: %w", b, err)
		}
	}
	for _, b := range p.remove {
		if err := del(b); err != nil {
			return fmt.Errorf("remove kill switch for %s: %w", b, err)
		}
	}
	return nil
}

func changed(p killSwitchPlan) string {
	if len(p.add)+len(p.remove) == 0 {
		return ""
	}
	var parts []string
	if len(p.add) > 0 {
		parts = append(parts, "added "+strings.Join(p.add, ", "))
	}
	if len(p.remove) > 0 {
		parts = append(parts, "removed "+strings.Join(p.remove, ", "))
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

// lanBridges lists the router's LAN bridges (br-lan, and br-guest when the
// guest network exists).
func lanBridges() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifs {
		if strings.HasPrefix(ifc.Name, "br-") {
			out = append(out, ifc.Name)
		}
	}
	sort.Strings(out)
	return out
}

// killSwitchMain is `transmog killswitch`: reconcile once and report.
func killSwitchMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("killswitch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "/etc/transmog/config.json", "path to the config file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if !platform.IsRouter() {
		fmt.Fprintln(stderr, "killswitch: only runs on the router")
		return exitUsage
	}
	cfg, _, _, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error:\n%v\n", err)
		return exitUsage
	}
	state, err := reconcileKillSwitch(cfg.KillSwitch)
	if err != nil {
		fmt.Fprintln(stderr, "killswitch:", err)
		return exitFail
	}
	fmt.Fprintln(stdout, "kill switch", state)
	return exitOK
}

// watchKillSwitch keeps the kill switch in step with GL's setting while
// serve runs: once at start, then whenever the config file changes (the GL
// UI, the switch script). onChange runs after a change was applied.
func watchKillSwitch(ctx context.Context, logger *log.Logger, enabled func() bool, onChange func()) {
	applied := enabled()
	apply := func(why string) {
		applied = enabled()
		if state, err := reconcileKillSwitch(applied); err != nil {
			logger.Printf("kill switch (%s): %v", why, err)
		} else {
			logger.Printf("kill switch %s (%s)", state, why)
		}
	}
	apply("start")
	last := stamp(glTailscaleConfig)
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if enabled() != applied {
				apply("setting changed in Settings")
			}
			if s := stamp(glTailscaleConfig); s != last {
				last = s
				apply("exit node setting changed")
				if onChange != nil {
					onChange()
				}
			}
		}
	}
}

// describeIntent says what GL's exit node setting now asks for, and where
// the side switch is.
func describeIntent() string {
	sw := ""
	if on, err := platform.SwitchOn(); err == nil {
		sw = " (switch toward the dot)"
		if on {
			sw = " (switch away from the dot)"
		}
	}
	in, err := platform.ReadExitNodeIntent()
	switch {
	case err != nil:
		return "exit node setting changed" + sw
	case !in.Enabled:
		return "tailscale disabled" + sw
	case !in.ExitNode.IsValid():
		return "exit node cleared: direct" + sw
	}
	return "exit node set to " + in.ExitNode.String() + ": home" + sw
}

// stamp identifies a file version by modification time and size.
func stamp(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprint(fi.ModTime().UnixNano(), fi.Size())
}
