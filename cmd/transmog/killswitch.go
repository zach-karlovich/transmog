package main

// The kill switch (opt-in, config kill_switch): while GL has an exit node
// set, forwarded IPv4 traffic from the LAN that Tailscale's rules do not
// carry is dropped instead of leaving via the WAN. IPv6 is not covered (the
// rule is IPv4; fail-closed warns on a router that routes IPv6), and neither
// is the router's own traffic. The cost is no internet while Tailscale is down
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
//
// The rules are only as current as the last reconcile. They do not exist
// between a reboot and the start of serve, and they stay in place while
// serve is stopped (docs/configuration.md says both). procd restarts a
// crashed serve without limit for that reason.

import (
	"context"
	"errors"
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
	"github.com/zach-karlovich/transmog/internal/paths"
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
// removals, so a bridge that must stay closed is never open in between.
// Every addition is tried even when one fails, so one bad bridge does not
// leave the others open. If any failed, the removals wait for the next try
// (closed is the safe side; in a plan that adds, they are bridges that went
// away). A plan that only removes goes on past a failure. A rule that is
// already there (EEXIST) or already gone (ENOENT) is success: the side
// switch's `transmog killswitch` may have got there first. The errors are
// joined.
func applyKillSwitch(p killSwitchPlan, add, del func(bridge string) error) error {
	var errs []error
	for _, b := range p.add {
		if err := add(b); err != nil && !errors.Is(err, os.ErrExist) {
			errs = append(errs, fmt.Errorf("add kill switch for %s: %w", b, err))
		}
	}
	if len(errs) > 0 {
		if len(p.remove) > 0 {
			errs = append(errs, fmt.Errorf("left stale kill switch rules for %s until the next try", strings.Join(p.remove, ", ")))
		}
		return errors.Join(errs...)
	}
	for _, b := range p.remove {
		if err := del(b); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove kill switch for %s: %w", b, err))
		}
	}
	return errors.Join(errs...)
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
	configPath := fs.String("config", paths.RouterConfig, "path to the config file")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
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
	k := &killSwitchWatch{
		reconcile: reconcileKillSwitch,
		enabled:   enabled,
		stamp:     func() string { return stamp(glTailscaleConfig) },
		onChange:  onChange,
		logger:    logger,
	}
	k.start()
	t := time.NewTicker(killSwitchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			k.step()
		}
	}
}

// killSwitchEvery is how often the watcher looks for a change, and how
// soon a failed apply is tried again.
const killSwitchEvery = 5 * time.Second

// killSwitchWatch is watchKillSwitch's state, apart from the ticker so a
// test can step it.
type killSwitchWatch struct {
	reconcile func(enabled bool) (string, error)
	enabled   func() bool
	stamp     func() string // the GL config file's version
	onChange  func()
	logger    *log.Logger

	applied  bool   // the kill_switch setting last applied
	last     string // the GL config version last seen
	retry    string // why the last apply failed and must be tried again, "" if it did not
	failures int    // failed applies in a row
	lastErr  string
}

func (k *killSwitchWatch) start() {
	k.applied, k.last = k.enabled(), k.stamp()
	k.apply("start")
}

// step looks for a change, or a failed apply to try again, and applies.
func (k *killSwitchWatch) step() {
	why := k.retry
	if k.enabled() != k.applied {
		why = "setting changed in Settings"
	}
	changed := false
	if s := k.stamp(); s != k.last {
		k.last, changed = s, true
		why = "exit node setting changed"
	}
	if why != "" {
		k.apply(why)
	}
	if changed && k.onChange != nil {
		k.onChange()
	}
}

// apply reconciles once. A failure is retried on the next tick until it
// succeeds. The log names each new failure, repeats an unchanged one about
// every five minutes, and says when it recovers, so a lasting failure is
// visible without flooding the log.
func (k *killSwitchWatch) apply(why string) {
	want := k.enabled()
	state, err := k.reconcile(want)
	if err != nil {
		k.retry = why
		k.failures++
		if msg := err.Error(); msg != k.lastErr || k.failures%60 == 1 {
			k.lastErr = msg
			k.logger.Printf("kill switch (%s): failed, trying again every %s (attempt %d): %v", why, killSwitchEvery, k.failures, err)
		}
		return
	}
	note := ""
	if k.failures > 0 {
		note = fmt.Sprintf(", after %d failed attempts", k.failures)
	}
	k.applied, k.retry, k.failures, k.lastErr = want, "", 0, ""
	k.logger.Printf("kill switch %s (%s%s)", state, why, note)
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
