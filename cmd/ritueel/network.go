//go:build !offline

package main

import (
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/publish/web"
)

// withNetwork gives the run the one network client. The offline build leaves this file out, and the client with it.
func withNetwork(env cli.Env) cli.Env {
	env.Network = web.New()
	return env
}
