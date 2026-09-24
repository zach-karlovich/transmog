package checks

import (
	"context"
	"testing"
)

func TestFirmware(t *testing.T) {
	if o := (Firmware{Model: "GL-MT3000", Version: "4.8.1"}).Run(context.Background()); o.Status != Pass {
		t.Errorf("verified: %+v", o)
	}
	if o := (Firmware{Model: "GL-MT3000", Version: "4.9.0"}).Run(context.Background()); o.Status != Warn || o.Value != "GL-MT3000, fw 4.9.0 (unverified)" {
		t.Errorf("new firmware: %+v", o)
	}
	if o := (Firmware{Model: "GL-MT6000", Version: "4.8.1"}).Run(context.Background()); o.Status != Warn {
		t.Errorf("new model: %+v", o)
	}
	if o := (Firmware{}).Run(context.Background()); o.Status != Skip {
		t.Errorf("not GL: %+v", o)
	}
}
