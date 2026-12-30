//go:build linux

package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/openpgpcard"
	"ritueel.id/ritueel/internal/window"
)

// CommandRig is the computer of the kit, for the test of the command `ritueel app` (command_test.go): the model cards and the
// person who answers, without the Sitting and the Keeper of the kit, which the command makes itself.
type CommandRig struct{ r *rig }

// NewCommandRig makes the computer. Everything that the command writes lies below home.
func NewCommandRig(t *testing.T, home string) *CommandRig {
	r := newRig(t)
	r.keeper.dir = home // the check for paths and secrets looks here
	return &CommandRig{r: r}
}

// OldKey writes the exported key of the person into a folder.
func (c *CommandRig) OldKey(folder string) {
	r := c.r
	r.t.Helper()
	keys, err := r.places.OldKeys()
	if err != nil {
		r.t.Fatal(err)
	}
	data, err := os.ReadFile(keys[0].Path)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "old-key.gpg"), data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (c *CommandRig) Readers() Readers    { return c.r.readers() }
func (c *CommandRig) Asker() window.Asker { return c.r.person }
func (c *CommandRig) Now() time.Time      { return c.r.clock() }
func (c *CommandRig) Serials() []uint32 {
	return []uint32{serials["root-a"], serials["root-b"], serials["day-a"]}
}
func (c *CommandRig) Secrets() []string { return allSecrets }
func (c *CommandRig) Said() (said []string) {
	c.r.person.mu.Lock()
	defer c.r.person.mu.Unlock()
	return append(said, c.r.person.said...)
}

// Change trusts the maker of the model cards.
func (c *CommandRig) Change() ceremony.ChangeInputs {
	v, err := openpgpcard.New(c.r.maker.Bundle(c.r.t))
	if err != nil {
		c.r.t.Fatal(err)
	}
	return ceremony.ChangeInputs{Evidence: map[handoff.Store]handoff.EvidenceVerifier{handoff.StoreOpenPGPCard: v}}
}

// Forget drops the watch of the program before, so that Drive waits for the one of the next.
func (c *CommandRig) Forget() {
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	c.r.tell = nil
}

// Drive takes the program that the command gave to the window, and waits until it watches the ports.
func (c *CommandRig) Drive(p window.Program) {
	r := c.r
	r.t.Helper()
	s, ok := p.(*Sitting)
	if !ok {
		r.t.Fatalf("the program of the window is a %T", p)
	}
	s.mu.Lock()
	s.seen = func(v View) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.states = append(r.states, v)
	}
	s.mu.Unlock()
	r.s = s
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		r.mu.Lock()
		ready := r.tell != nil
		r.mu.Unlock()
		if ready {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatal("the program does not watch the ports")
		}
	}
}

// Walk does what the page asks until a state is the wanted one.
func (c *CommandRig) Walk(until func(View) bool) View { return c.r.walk(until) }

// Finished is a state in which the goal was done.
func (c *CommandRig) Finished(v View) bool { return finished(v) }

// Clean holds that no state had a secret, a serial number or a path.
func (c *CommandRig) Clean() { c.r.clean() }
