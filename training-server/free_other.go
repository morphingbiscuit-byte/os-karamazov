//go:build !linux

package main

// The receiver runs on Linux. This is for tests on other systems.
func freeBytes(string) uint64 { return 1 << 62 }
