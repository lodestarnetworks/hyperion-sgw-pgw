//go:build linux

// Package controlstartup prepares the first control-plane procedure after startup.
package controlstartup

import (
	"reflect"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// Procedures returns a once-only startup hook for the supplied hot functions.
// Only existing code pages intersecting the named function bodies are requested.
// These read-only pages remain reclaimable. A restricted or older kernel keeps
// its usual demand paging behavior.
func Procedures(functions ...any) func() {
	return sync.OnceFunc(func() {
		page := uintptr(unix.Getpagesize())
		remaining := uintptr(256 << 10)
		for _, function := range functions {
			pc := reflect.ValueOf(function).Pointer()
			start, size := codePages(pc, page, remaining)
			if size == 0 {
				continue
			}
			_, _, errno := unix.Syscall(unix.SYS_MADVISE, start, size, unix.MADV_POPULATE_READ)
			if errno != 0 {
				return
			}
			remaining -= size
		}
	})
}

func codePages(pc, page, limit uintptr) (start, size uintptr) {
	fn := runtime.FuncForPC(pc)
	if fn == nil || limit < page {
		return 0, 0
	}
	start = fn.Entry() &^ (page - 1)
	size = page
	for size+page <= limit {
		next := runtime.FuncForPC(start + size)
		if next == nil || next.Entry() != fn.Entry() {
			break
		}
		size += page
	}
	return start, size
}
