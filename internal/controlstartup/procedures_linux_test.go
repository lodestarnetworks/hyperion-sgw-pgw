//go:build linux

package controlstartup

import (
	"reflect"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCodePagesSelectOnlyNamedFunction(t *testing.T) {
	page := uintptr(unix.Getpagesize())
	pc := reflect.ValueOf(codePages).Pointer()
	entry := runtime.FuncForPC(pc).Entry()
	base, size := codePages(pc, page, 4*page)
	if base%page != 0 || pc < base || pc >= base+size || size == 0 || size > 4*page {
		t.Fatalf("invalid text span of %d bytes", size)
	}
	for offset := page; offset < size; offset += page {
		if f := runtime.FuncForPC(base + offset); f == nil || f.Entry() != entry {
			t.Fatal("included another function's whole page")
		}
	}
	if f := runtime.FuncForPC(base + size); size < 4*page && f != nil && f.Entry() == entry {
		t.Fatal("missed named function's next page")
	}
	if _, n := codePages(0, page, 4*page); n != 0 {
		t.Fatal("accepted non-function address")
	}
	if _, n := codePages(pc, page, page-1); n != 0 {
		t.Fatal("exceeded remaining budget")
	}
}
