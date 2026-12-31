//go:build !linux

package main

// startAgain is [cli.Env.Again]. A secret is opened on Linux only, so there is no place to start again in.
var startAgain func() error

func tidyAfterStartAgain(string) {}
