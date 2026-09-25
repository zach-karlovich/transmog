//go:build !linux

package platform

// ReadUplink names the default route's interface. Reading the Wi-Fi
// network name on macOS needs Location permission, so only the interface
// and gateway are reported here.
func ReadUplink() (Uplink, error) {
	gw, err := DefaultGateway()
	if err != nil {
		return Uplink{}, err
	}
	return Uplink{Interface: gw.Interface, Gateway: gw.IP}, nil
}
