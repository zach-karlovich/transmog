//go:build darwin

package platform

import (
	"os"
	"strings"
)

// interfacesPlist is where macOS keeps its list of network interfaces, with
// the kind of each (Wi-Fi or Ethernet). Every user can read it.
const interfacesPlist = "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist"

func interfaceKind(name string) string {
	switch interfaceBase(name) {
	case "utun", "ipsec":
		return KindTunnel
	case "en":
		raw, err := os.ReadFile(interfacesPlist)
		if err != nil {
			return KindNetwork // a real network either way
		}
		return enKind(string(raw), name)
	case "bridge", "pdp_ip":
		return KindNetwork
	}
	return KindUnknown
}

// enKind finds name in the text of the interfaces list and returns
// KindWiFi or KindEthernet, or KindNetwork when the list does not say.
//
// The file is an XML property list whose keys are sorted, so within one
// interface "BSD Name" comes before "SCNetworkInterfaceType". That is all
// this reads of it: no XML package, and nothing else from the file.
func enKind(plist, name string) string {
	const nameKey, typeKey = "<key>BSD Name</key>", "<key>SCNetworkInterfaceType</key>"
	for _, entry := range strings.Split(plist, nameKey)[1:] {
		if plistString(entry) != name {
			continue
		}
		_, after, found := strings.Cut(entry, typeKey)
		if !found {
			return KindNetwork
		}
		switch plistString(after) {
		case "IEEE80211":
			return KindWiFi
		case "Ethernet":
			return KindEthernet
		}
		return KindNetwork
	}
	return KindNetwork
}

// plistString is the text of the first <string> element in s.
func plistString(s string) string {
	_, after, found := strings.Cut(s, "<string>")
	if !found {
		return ""
	}
	value, _, found := strings.Cut(after, "</string>")
	if !found {
		return ""
	}
	return strings.TrimSpace(value)
}
