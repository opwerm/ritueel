//go:build !linux

package weblink

import "os/exec"

// openers is empty: the app runs on Linux only (package window), so nothing opens a link here.
var openers []string

func apart(*exec.Cmd) {}
