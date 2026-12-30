//go:build offline

package main

import "ritueel.id/ritueel/internal/cli"

// withNetwork changes nothing: the offline build has no network client.
func withNetwork(env cli.Env) cli.Env { return env }
