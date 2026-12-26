package main

import "syscall"

// freeBytes is what the disk of a folder has left for ordinary users. When it cannot be told, it stops nothing.
func freeBytes(dir string) uint64 {
	var s syscall.Statfs_t
	if syscall.Statfs(dir, &s) != nil {
		return 1 << 62
	}
	return s.Bavail * uint64(s.Bsize)
}
