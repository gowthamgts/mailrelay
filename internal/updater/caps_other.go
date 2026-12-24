//go:build !linux

package updater

func hasFileCapabilities(string) bool { return false }
