package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/platform"
)

func runRemote(t *testing.T, cloud, dropbear string, procs ...string) Outcome {
	files := map[string]string{"gl-cloud": cloud, "dropbear": dropbear}
	return RemoteAccess{
		ReadUCI:   func(name string) ([]platform.UCISection, error) { return uci(t, files[name]), nil },
		Processes: func() ([]string, error) { return procs, nil },
	}.Run(context.Background())
}

func TestRemoteAccess(t *testing.T) {
	off := "config cloud\n\toption log 'INFO'\n"
	pw := "config dropbear 'main'\n\toption PasswordAuth 'on'\n"
	o := runRemote(t, off, pw, "dropbear", "tailscaled")
	if o.Status != Pass || !strings.Contains(o.Detail, "SSH accepts passwords") {
		t.Fatalf("GL default: got %+v", o)
	}
	on := "config cloud\n\toption enable '1'\n"
	if o := runRemote(t, on, pw); o.Status != Warn || !strings.Contains(o.Detail, "GoodCloud") {
		t.Fatalf("cloud on: got %+v", o)
	}
	if o := runRemote(t, off, pw, "rtty"); o.Status != Warn || !strings.Contains(o.Detail, "rtty") {
		t.Fatalf("rtty: got %+v", o)
	}
	// An empty process list was not read: transmog itself is always in it.
	if o := runRemote(t, off, pw); o.Status != Warn || o.Value != "unverified" {
		t.Fatalf("no process list: got %+v", o)
	}
}
