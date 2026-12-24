//go:build linux || darwin

package history

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The sets of a personal bundle held to each other: a later ceremony only adds to the certificate of the key, and a set that a closing record lists is
// judged by the plan of the ceremony that it closed and is no part of the row.

// pcSet is one personal set: a certificate, its armoured form and the fingerprint of its key.
type pcSet struct {
	cert, armoured []byte
	fp             string
}

// pcBroken is the smallest bundle with a row that is broken: a second set of another key.
func pcBroken(t *testing.T) (*bundle, []wf) {
	b := newBundle(t)
	b.apply(pcMake(t, 0, "Quokka").at(1))
	other := pcMake(t, 1, "Quokka")
	return b, []wf{{PersonalSetContinuity, pcCert(b.apply(other.at(2)), other)}}
}

// pcMake is the certificate of the key of a variant that has the named user IDs. A certificate with fewer names is the one with all of them without the
// packets of the others, so that the certificates of one key hold the same bytes (a signature that is made twice is two signatures).
func pcMake(t testing.TB, variant int, users ...string) pcSet {
	t.Helper()
	pcOnce.Lock()
	defer pcOnce.Unlock()
	if _, ok := pcWhole[variant]; !ok {
		var ids []exporttest.Identity
		for _, u := range []string{"Quokka", "Numbat", "Bilby"} {
			ids = append(ids, exporttest.Identity{Name: u, Email: strings.ToLower(u) + "@example.org"})
		}
		cert, _, fp := qrKeyFor(t, variant, ids...)
		pcWhole[variant] = pcSet{cert: cert, fp: fp}
	}
	whole := pcWhole[variant]
	var cert []byte
	keep := true
	for rest := whole.cert; len(rest) > 0; {
		tag, n, head := rest[0]&0x3F, int(rest[1]), 2 // the shortest header of the new form, as every certificate of a set has it
		if n >= 192 {
			n, head = (n-192)<<8+int(rest[2])+192, 3
		}
		switch tag {
		case 13: // a user ID, and the signatures after it
			text := string(rest[head : head+n])
			keep = slices.ContainsFunc(users, func(u string) bool { return strings.HasPrefix(text, u) })
		case 14: // a subkey
			keep = true
		}
		if keep {
			cert = append(cert, rest[:head+n]...)
		}
		rest = rest[head+n:]
	}
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	return pcSet{cert, armoured, whole.fp}
}

// pcWhole holds the certificate with all the user IDs of each variant, made once.
var (
	pcOnce  sync.Mutex
	pcWhole = map[int]pcSet{}
)

// at makes a ceremony write the set at a trust number. Its plan names the key too, as the plan of an apply does, so that a ceremony that stopped after it
// can be closed.
func (s pcSet) at(seq int64) func(*rec) {
	set := qrPersonalFrom(s.cert, s.armoured, s.fp, seq, nil)
	return func(r *rec) {
		set(r)
		r.plan.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: s.fp, Copyable: true}
		r.refresh()
	}
}

func pcCert(r *rec, s pcSet) string { return "trust/" + r.set + "/" + s.fp + ".pgp" }

func TestALaterPersonalSetHoldsEveryPacketOfTheOneBeforeIt(t *testing.T) {
	one, two, three := pcMake(t, 0, "Quokka"), pcMake(t, 0, "Quokka", "Numbat"), pcMake(t, 0, "Quokka", "Numbat", "Bilby")
	other := pcMake(t, 1, "Quokka")
	if err := openpgp.CertExtends(one.cert, two.cert); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for name, c := range map[string]struct {
		sets []pcSet
		bad  int // the set with the finding, from 1; 0 for a clean history
		says string
	}{
		"each adds to the one before":                   {[]pcSet{one, two, three}, 0, ""},
		"a set that lost a user ID":                     {[]pcSet{one, three, two}, 3, "does not hold every packet"},
		"a set that starts again from an older one":     {[]pcSet{one, two, one}, 3, "does not hold every packet"},
		"a set of another key":                          {[]pcSet{one, two, other}, 3, "is of another key"},
		"only the set that broke the row has a finding": {[]pcSet{two, one, two}, 2, "does not hold every packet"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			var recs []*rec
			for i, s := range c.sets {
				recs = append(recs, b.apply(s.at(int64(i+1))))
			}
			rep := b.run()
			if c.bad == 0 {
				wantFindings(t, rep, nil)
				return
			}
			path := pcCert(recs[c.bad-1], c.sets[c.bad-1])
			wantFindings(t, rep, []wf{{PersonalSetContinuity, path}})
			if d := detail(rep, PersonalSetContinuity, path); !strings.Contains(d, c.says) {
				t.Errorf("the finding says %q", d)
			}
		})
	}
}

// A set that is not whole has its own finding, and the sets on its two sides are held to each other.
func TestASetThatIsNotWholeIsLeftOutOfTheRow(t *testing.T) {
	one, two := pcMake(t, 0, "Quokka"), pcMake(t, 0, "Quokka", "Numbat")
	for name, c := range map[string]struct {
		last pcSet
		more bool
	}{"the row goes on": {two, false}, "the row is broken past it": {pcMake(t, 0, "Bilby"), true}} {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			b.apply(one.at(1))
			middle := b.apply(two.at(2))
			last := b.apply(c.last.at(3))
			b.put("trust/"+middle.set+"/more.txt", []byte("x"))
			want := []wf{{FileUnlisted, "trust/" + middle.set + "/more.txt"}, {PersonalSetInvalid, "trust/" + middle.set}}
			if c.more {
				want = append(want, wf{PersonalSetContinuity, pcCert(last, c.last)})
			}
			wantFindings(t, b.run(), want)
		})
	}
}

func TestASetOfAStoppedPersonalCeremonyIsJudgedByItsPlanAndIsNoPartOfTheRow(t *testing.T) {
	one, two, three := pcMake(t, 0, "Quokka"), pcMake(t, 0, "Quokka", "Numbat"), pcMake(t, 0, "Quokka", "Bilby")
	for name, c := range map[string]struct {
		stopped func(r *rec)
		finding bool
	}{
		"as its plan says":                  {func(*rec) {}, false},
		"the plan names another number":     {func(r *rec) { n := int64(5); r.plan.TrustSequence = &n; r.refresh() }, true},
		"the plan names another key":        {func(r *rec) { r.plan.Root.OpenPGP = strings.Repeat("a", 40); r.refresh() }, true},
		"the plan names no key":             {func(r *rec) { r.plan.Root = nil; r.refresh() }, true},
		"the plan is not a file of a plan":  {func(r *rec) { r.rawPlan = []byte("{}\n") }, true},
		"the attempt names another plan":    {func(r *rec) { r.rawPlan = append(must(r.plan.Canonical()), '\n') }, true},
		"the certificate is of another key": {func(*rec) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			b.apply(one.at(1))
			left := two
			opts := []func(*rec){left.at(2), c.stopped}
			if name == "the certificate is of another key" {
				left = pcMake(t, 1, "Quokka")
				opts = []func(*rec){left.at(2), func(r *rec) { r.plan.Root.OpenPGP = one.fp; r.refresh() }}
			}
			stopped := b.unfinished(opts...)
			b.closing(stopped, listsLeftover(stopped, nil))
			// the ceremony that is made again starts from the first set and never from the one that was closed
			b.apply(three.at(3))
			rep := b.run()
			if !c.finding {
				wantFindings(t, rep, nil)
				return
			}
			found := false
			for _, f := range findingsOf(rep) {
				found = found || f.code == PersonalSetInvalid && strings.HasPrefix(f.path, "trust/"+stopped.set)
				if f.code == PersonalSetContinuity {
					t.Errorf("a closed set took part in the row: %v", f)
				}
			}
			if !found {
				t.Errorf("findings %v, want personal-set-invalid at the closed set", findingsOf(rep))
			}
		})
	}
}
