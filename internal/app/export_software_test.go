//go:build linux

package app

import (
	"path/filepath"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/smartcard/openpgpcardtest"
)

// SoftwareAcrossAnEnd leads the goal of a software key to its main keys, ends the program, and goes on to the end, with the
// keeper that stored gives at each start. It is for a test of this folder that brings a keeper of another package.
func SoftwareAcrossAnEnd(t *testing.T, stored func() Keeper) {
	t.Helper()
	r := newRig(t)
	r.dayCard("sign-a", openpgpcardtest.Options{})
	r.want, r.stored = softwareWish, stored
	r.start()
	stepIs := func(v View, title string) bool {
		return v.Goal != nil && v.Goal.Open && v.Goal.Steps[v.Goal.At].base().Title == title && v.Goal.Now.Phase != PhaseWork
	}
	r.walk(func(v View) bool { return stepIs(v, "Make the two main keys") })
	r.stop()
	r.start()

	_, v := r.view(0)
	sign := func(s Step) bool { return s.base().Title == "Make the signing key of sign-a" }
	if v.Goal == nil || v.Goal.Title != "Make a GPG key for my software" || !slices.ContainsFunc(v.Goal.Steps, sign) {
		t.Fatalf("after the start: %s", asJSON(t, v.Goal))
	}
	v = r.walk(finished)
	if v.Just.Made != waySoftware {
		t.Errorf("made %q", v.Just.Made)
	}
	if r.days[serials["sign-a"]].model.PublicKey(openpgpcardtest.Signature) == nil {
		t.Error("the signing card holds no key")
	}
	if files, err := filepath.Glob(filepath.Join(r.keeper.dir, "places", "Blue stick", "*.gpg")); err != nil || len(files) == 0 {
		t.Errorf("no keyring file: %v", err)
	}
	r.stop()
	r.clean()
}
