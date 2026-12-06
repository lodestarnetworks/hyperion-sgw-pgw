//go:build !linux

package controlstartup

// Procedures permits control-plane startup on systems without Linux madvise.
func Procedures(...any) func() { return func() {} }
