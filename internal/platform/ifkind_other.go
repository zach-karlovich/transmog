//go:build !darwin && !linux

package platform

// interfaceKind classifies nothing on this system yet, so computer mode
// reports "not verified" here and never a pass.
func interfaceKind(string) string { return KindUnknown }
