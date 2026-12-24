package updater

import "syscall"

// hasFileCapabilities reports whether path was given capabilities with setcap.
// They belong to the file, so a replacement binary couldn't bind port 25.
func hasFileCapabilities(path string) bool {
	n, err := syscall.Getxattr(path, "security.capability", nil)
	return err == nil && n > 0
}
