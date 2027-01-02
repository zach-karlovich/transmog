package main

// `transmog config`: the settings in plain words, and where the file is.
// It contacts nothing and changes nothing.

import (
	"fmt"
	"io"
	"strings"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

func configMain(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("config")
	configFlag(fs)
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	path, _ := configFile(fs)
	cfg, found, warnings, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "transmog config: %s does not load:\n", shown(path))
		for _, p := range shownProblems(err, path) {
			fmt.Fprintln(stderr, "  "+p)
		}
		return exitUsage
	}

	h := newHelp(stdout)
	row := func(name, value, gloss string) {
		label := fmt.Sprintf("%-17s", name)
		if gloss != "" && len(value) <= 18 {
			h.line(label + h.s.Value(value) + strings.Repeat(" ", 18-len(value)) + h.s.Faint(gloss))
			return
		}
		for i, l := range wrapText(value, helpWidth-17) {
			if i > 0 {
				label = strings.Repeat(" ", 17)
			}
			h.line(label + h.s.Value(l))
		}
	}
	file := shown(path)
	if !found {
		file += " (not created yet)"
	}
	h.blank()
	row("Settings file", file, "")
	h.blank()

	switch {
	case !platform.ComputerMode || platform.IsRouter() || cfg.NamesRouter():
		row("Home IP", orNotSet(cfg.HomeIP), "where traffic should exit")
		row("Exit node", orNotSet(cfg.ExitNode.Host), "the tunnel home")
		row("Home server", orNotSet(cfg.NAS.Host), "proves the path goes home")
		if platform.IsRouter() {
			row("Kill switch", onOff(cfg.KillSwitch), "")
		} else {
			row("Travel router", cfg.RouterAddr.String(), "")
		}
		row("Tunnel", tunnelSetting(cfg), "")
		h.blank()
		if platform.IsRouter() {
			h.para(`"transmog setup" changes the first three, and Settings on the status page edits the whole file. "transmog help settings" explains every line of it.`)
		} else {
			h.para(`These settings name a travel router, so transmog checks that router's network from this laptop. "transmog help settings" explains every line of the file.`)
		}
	default:
		rows := approvedRows(cfg)
		row(rows[0][0], rows[0][1], "where your traffic should come out")
		row(rows[1][0], rows[1][1], "who should answer DNS")
		filtered := "not checked"
		if cfg.DNS.ExpectFiltered {
			filtered = "checked"
		}
		row(checks.Names["dns-sinkhole"], filtered, "")
		if cfg.Profile != config.ProfileUnset {
			row("Tunnel", tunnelSetting(cfg), "")
		}
		h.blank()
		if found {
			h.para(`Change the first two with "transmog setup". "transmog help settings" explains every line of the file.`)
		} else {
			h.para(`"transmog setup" creates the file: two questions, about a minute. "transmog help settings" explains every line of it.`)
		}
	}
	for _, w := range warnings {
		h.blank()
		h.para("Note: " + shownIn(w, path))
	}
	return exitOK
}

func orNotSet(s string) string {
	if s == "" {
		return "not set"
	}
	return s
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// tunnelSetting is expected_egress in plain words.
func tunnelSetting(cfg *config.Config) string {
	switch cfg.Profile {
	case config.ProfileHome:
		return `must be up (expected_egress is "home")`
	case config.ProfileDirect:
		return `off on purpose (expected_egress is "direct")`
	case config.ProfileNone:
		return `none expected (expected_egress is "none")`
	}
	return "worked out on every run"
}
