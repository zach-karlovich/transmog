package checks

// remote-access: does anyone besides you have a way into the router?
//
// GL routers can be managed from GL's cloud (GoodCloud) and reached through
// a vendor remote terminal (rtty). Either gives a third party a standing
// path into the router that sits in front of every LAN device. The check
// reads their configuration and looks for the processes. SSH password
// logins are noted, not flagged: WAN input is dropped (see wan-exposure),
// so only the LAN and the tailnet can reach SSH.
//
// A pass proves: GoodCloud is not enabled and no rtty process runs
// (positive control: the configs were read, and the process list was not
// empty, which it cannot be while transmog runs). Without GL's cloud
// settings (plain OpenWrt) there is no GoodCloud to check, and the check
// skips.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/zach-karlovich/transmog/internal/platform"
)

// RemoteAccess inspects vendor remote-management paths.
type RemoteAccess struct {
	ReadUCI   func(name string) ([]platform.UCISection, error)
	Processes func() ([]string, error) // command names of running processes
}

func (RemoteAccess) Info() Info {
	return Info{ID: "remote-access", Category: "router", Scope: ScopeRouter}
}

func (c RemoteAccess) Run(context.Context) Outcome {
	const expected = "no vendor remote access"
	cloud, err := c.ReadUCI("gl-cloud")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return skipped("no GL.iNet cloud settings: not GL firmware, so there is no GoodCloud to check")
	case err != nil:
		return Outcome{Status: Warn, Value: "unverified", Expected: expected, Detail: "GL cloud settings unreadable: " + err.Error()}
	}
	var open, notes []string
	for _, s := range cloud {
		if s.Type == "cloud" && s.Get("enable") == "1" {
			open = append(open, "GoodCloud is enabled: GL's cloud can manage this router")
		}
	}
	procs, procErr := c.Processes()
	for _, p := range procs {
		if p == "rtty" {
			open = append(open, "rtty is running: a remote terminal into the router")
			break
		}
	}
	if db, err := c.ReadUCI("dropbear"); err == nil {
		for _, s := range db {
			if s.Type == "dropbear" && s.Get("PasswordAuth") != "off" && s.Get("PasswordAuth") != "0" {
				notes = append(notes, "SSH accepts passwords (LAN and tailnet only); key-only: uci set dropbear.@dropbear[0].PasswordAuth=off")
				break
			}
		}
	}
	if len(open) > 0 {
		return Outcome{Status: Warn, Value: "vendor access on", Expected: expected,
			Detail: strings.Join(append(open, "turn it off in the GL admin panel unless you use it"), "; ")}
	}
	if procErr != nil || len(procs) == 0 {
		return Outcome{Status: Warn, Value: "unverified", Expected: expected,
			Detail: fmt.Sprintf("GoodCloud is off, but the process list could not be read (%v), so a running rtty is not ruled out", procErr)}
	}
	return Outcome{Status: Pass, Value: "none", Expected: expected,
		Detail: strings.Join(append([]string{"GoodCloud off, no rtty"}, notes...), "; ")}
}
