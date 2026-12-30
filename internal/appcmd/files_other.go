//go:build !linux && !darwin

package appcmd

import "errors"

// There is no window on such a system (record 0017, rule 8), so there is no app.

func start(string) []byte { return nil }

func lockOne(string) (func(), error) { return nil, errors.New("the app works on Linux only") }
