package keyend_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/keyend"
)

const day = 24 * time.Hour

// now is long after the day of every question that says nothing else.
var now = time.Date(2027, 6, 1, 10, 0, 0, 0, time.UTC)

func date(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

func covered(kind, object string) keyend.Need {
	return keyend.Need{Kind: kind, Object: object, By: "B", Until: now.Add(200 * day)}
}

// question is one whose answer is yes: A ends, C took its place, and everything is under another key.
func question() keyend.Question {
	return keyend.Question{
		Key:        "A",
		Active:     []keyend.Key{{Label: "A", Signs: true}, {Label: "B", Signs: true}, {Label: "C", Signs: true}},
		ReplacedBy: "C", Until: date("2027-05-31"),
		Needs: []keyend.Need{
			covered(keyend.NeedIntermediate, "delegations/services"), covered(keyend.NeedSubkey, "delegations/release"),
			covered(keyend.NeedSSH, "delegations/ssh"), covered(keyend.NeedSign, "me"),
			covered(keyend.NeedAuthenticate, "me"), covered(keyend.NeedEncrypt, "me"),
		},
		NeedsRead: true, Now: now,
	}
}

func codes(a keyend.Answer) (out []string) {
	for _, o := range a.Obstacles {
		out = append(out, o.Code)
	}
	return out
}

func TestAKeyEndsWhenItsDayIsOverAndNothingDependsOnIt(t *testing.T) {
	if a := keyend.Judge(question()); !a.MayEnd() || len(a.Obstacles) != 0 {
		t.Fatal(a)
	}
	// An answer that nobody made is no yes.
	if (keyend.Answer{}).MayEnd() {
		t.Fatal("the zero answer lets a key end")
	}
}

func TestTheLastActiveKeyNeverEnds(t *testing.T) {
	for name, change := range map[string]func(q *keyend.Question){
		"alone": func(q *keyend.Question) { q.Active = q.Active[:1] },
		"alone, and the holder wants a smaller set": func(q *keyend.Question) {
			q.Active, q.ReplacedBy, q.Until = q.Active[:1], "", time.Time{}
			q.RetireOn, q.Reason = date("2027-05-31"), "no root any more"
		},
		"the only other key cannot sign": func(q *keyend.Question) {
			q.Active = []keyend.Key{{Label: "A", Signs: true}, {Label: "C", Why: "its certificate ended"}}
		},
		"no key at all": func(q *keyend.Question) { q.Active = nil },
	} {
		q := question()
		change(&q)
		if a := keyend.Judge(q); a.MayEnd() || !slices.Contains(codes(a), keyend.LastRoot) {
			t.Errorf("%s: %v", name, a)
		}
	}
}

func TestEveryRefusalHasItsCodeAndSaysWhatToDo(t *testing.T) {
	for name, c := range map[string]struct {
		change      func(q *keyend.Question)
		code, words string
	}{
		"a key that is not active":        {func(q *keyend.Question) { q.Key = "D" }, keyend.RootAbsent, "D is not an active root key"},
		"the old key cannot sign":         {func(q *keyend.Question) { q.Active[0] = keyend.Key{Label: "A", Why: "its certificate ended"} }, keyend.RootAbsent, "Revoke it instead"},
		"another key cannot sign":         {func(q *keyend.Question) { q.Active[1] = keyend.Key{Label: "B", Why: "its primary ended"} }, keyend.RootAbsent, "its primary ended"},
		"one label twice":                 {func(q *keyend.Question) { q.Active[1].Label = "C" }, keyend.RootAbsent, "twice"},
		"no replacement and no word":      {func(q *keyend.Question) { q.ReplacedBy, q.Until = "", time.Time{} }, keyend.TargetRequired, "fewer root keys"},
		"a replacement that is not there": {func(q *keyend.Question) { q.ReplacedBy = "D" }, keyend.TargetRequired, "D is not an active root key"},
		"a key that replaces itself":      {func(q *keyend.Question) { q.ReplacedBy = "A" }, keyend.TargetRequired, "itself"},
		"a replacement and no day":        {func(q *keyend.Question) { q.Until = time.Time{} }, keyend.OverlapOpen, "no day"},
		"the day is not over":             {func(q *keyend.Question) { q.Until = date("2027-06-01") }, keyend.OverlapOpen, "2027-06-01"},
		"an earlier day with no reason":   {func(q *keyend.Question) { q.Until, q.RetireOn = date("2027-12-01"), date("2027-05-01") }, keyend.OverlapOpen, "reason"},
		"a reason of spaces":              {func(q *keyend.Question) { q.Until, q.RetireOn, q.Reason = date("2027-12-01"), date("2027-05-01"), "  " }, keyend.OverlapOpen, "reason"},
		"an earlier day that is not over": {func(q *keyend.Question) { q.Until, q.RetireOn, q.Reason = date("2027-12-01"), date("2027-06-01"), "x" }, keyend.OverlapOpen, "2027-06-01"},
		"a moved day that is later":       {func(q *keyend.Question) { q.RetireOn, q.Reason = date("2027-07-01"), "more time" }, keyend.OverlapOpen, "2027-07-01"},
		"no clock":                        {func(q *keyend.Question) { q.Now = time.Time{} }, keyend.OverlapOpen, "time"},
		"a list that was not read":        {func(q *keyend.Question) { q.NeedsRead, q.Needs = false, nil }, keyend.StillNeeded, "could not read"},
	} {
		q := question()
		c.change(&q)
		a := keyend.Judge(q)
		i := slices.IndexFunc(a.Obstacles, func(o keyend.Obstacle) bool { return o.Code == c.code })
		if a.MayEnd() || i < 0 {
			t.Errorf("%s: %v", name, a)
			continue
		}
		if o := a.Obstacles[i]; o.Do == "" || !strings.Contains(o.Why+" "+o.Do, c.words) {
			t.Errorf("%s: %+v does not say %q", name, o, c.words)
		}
	}
}

// Each kind of thing that can depend on a root key holds it, and has its own words for what to do.
func TestEachKindOfDependencyHoldsTheKey(t *testing.T) {
	seen := map[string]string{}
	for _, kind := range keyend.NeedKinds() {
		for name, n := range map[string]keyend.Need{
			"under no other key":             {},
			"under a key that ends":          {By: "A", Until: now.Add(200 * day)},
			"under a key that is not active": {By: "D", Until: now.Add(200 * day)},
			"for 29 days":                    {By: "B", Until: now.Add(30*day - time.Second)},
			"with no end said":               {By: "B"},
			"that ended":                     {By: "B", Until: now.Add(-day)},
			"that is not known":              {By: "B", Until: now.Add(200 * day), Unknown: "the file cannot be read"},
		} {
			n.Kind, n.Object = kind, "delegations/x"
			q := question()
			q.Needs = append(q.Needs, n)
			a := keyend.Judge(q)
			if a.MayEnd() || !slices.Equal(codes(a), []string{keyend.StillNeeded}) {
				t.Errorf("%s %s: %v", kind, name, a)
				continue
			}
			o := a.Obstacles[0]
			if o.Kind != kind || o.Object != "delegations/x" || o.Why == "" || o.Do == "" {
				t.Errorf("%s %s: %+v", kind, name, o)
			}
			if n.Unknown != "" && !strings.Contains(o.Why, n.Unknown) {
				t.Errorf("%s %s: %+v", kind, name, o)
			}
			if n.Unknown == "" {
				seen[o.Do] = kind
			}
		}
	}
	// The three things that a person's primary carries share one text.
	if len(seen) != len(keyend.NeedKinds())-2 {
		t.Errorf("%d texts for %d kinds", len(seen), len(keyend.NeedKinds()))
	}
	// A kind that this program does not know holds the key, also when it looks covered.
	q := question()
	q.Needs = append(q.Needs, covered("something-new", "x"))
	if a := keyend.Judge(q); a.MayEnd() || a.Obstacles[0].Kind != "something-new" {
		t.Error(a)
	}
	// The caller may know better what helps.
	q = question()
	q.Needs = []keyend.Need{{Kind: keyend.NeedIntermediate, Object: "delegations/x", Do: "Wait until it ends."}}
	if a := keyend.Judge(q); a.MayEnd() || a.Obstacles[0].Do != "Wait until it ends." {
		t.Error(a)
	}
	// Thirty days are enough.
	q = question()
	q.Needs = []keyend.Need{{Kind: keyend.NeedIntermediate, Object: "delegations/x", By: "B", Until: now.Add(30 * day)}}
	if a := keyend.Judge(q); !a.MayEnd() {
		t.Error(a)
	}
}

func TestAllObstaclesAreNamedAtOnce(t *testing.T) {
	q := question()
	q.Until = date("2027-12-01")
	q.Needs = []keyend.Need{{Kind: keyend.NeedIntermediate, Object: "delegations/one"}, {Kind: keyend.NeedSSH, Object: "delegations/two"}}
	a := keyend.Judge(q)
	if !slices.Equal(codes(a), []string{keyend.OverlapOpen, keyend.StillNeeded, keyend.StillNeeded}) || a.Obstacles[1].Object != "delegations/one" || a.Obstacles[2].Object != "delegations/two" {
		t.Fatal(a)
	}
}

// The day is over at the end of it, in UTC. A holder in another place gives the same answer.
func TestTheDayIsOverWhenItEndsInUTC(t *testing.T) {
	q := question()
	q.Needs = nil
	last := date("2027-06-01")
	q.Until = last
	for at, want := range map[time.Time]bool{
		last: false, last.Add(day - time.Second): false, last.Add(day): true,
		last.Add(day - time.Second).In(time.FixedZone("east", 14*3600)): false,
	} {
		q.Now = at
		if a := keyend.Judge(q); a.MayEnd() != want {
			t.Errorf("%s: %v", at, a)
		}
	}
	// A moved day with a reason counts alone, and so does the word that the set gets smaller.
	q.Now = now
	q.Until, q.RetireOn, q.Reason = date("2027-12-01"), date("2027-05-01"), "the old card is worn"
	if a := keyend.Judge(q); !a.MayEnd() {
		t.Error(a)
	}
	q.ReplacedBy, q.Until = "", time.Time{}
	if a := keyend.Judge(q); !a.MayEnd() {
		t.Error(a)
	}
}

// Below a certificate root the answer says what it cannot see, also when it is yes.
func TestTheAnswerSaysWhatItCannotSee(t *testing.T) {
	q := question()
	if a := keyend.Judge(q); len(a.Unseen) != 0 {
		t.Error(a)
	}
	q.CertificateRoot = true
	a := keyend.Judge(q)
	if !a.MayEnd() || !slices.Equal(a.Unseen, []string{keyend.UnseenMachineTrust}) {
		t.Error(a)
	}
	if text, ok := keyend.UnseenText(a.Unseen[0], "A"); !ok || !strings.Contains(text, "cannot see") || !strings.Contains(text, "root key A") {
		t.Error(text, ok)
	}
	if text, ok := keyend.UnseenText("something-new", "A"); ok || text != "" {
		t.Error(text, ok)
	}
}

// Two certificates of the key for one thing are one obstacle, which says how many and until when.
func TestTwoCertificatesForOneThingAreOneObstacle(t *testing.T) {
	one := keyend.Need{Kind: keyend.NeedIntermediate, Object: "delegations/x", Given: 2, GivenUntil: date("2027-09-01")}
	other := one
	other.Given, other.GivenUntil, other.By, other.Until = 1, date("2027-12-01"), "B", now.Add(day)
	q := question()
	q.NeedsRead = false // an obstacle before them
	q.Needs = []keyend.Need{{Kind: keyend.NeedSSH, Object: "delegations/x"}, one, other, {Kind: keyend.NeedIntermediate, Object: "delegations/y", Given: 1, GivenUntil: date("2027-10-01")}}
	a := keyend.Judge(q)
	if len(a.Obstacles) != 4 {
		t.Fatalf("%+v", a.Obstacles)
	}
	why := a.Obstacles[2].Why
	for _, words := range []string{"depends on A alone.", "What B gave to", "A signed 3 certificates for it that are still valid, the last one until 2027-12-01."} {
		if !strings.Contains(why, words) {
			t.Errorf("%q does not say %q", why, words)
		}
	}
	for _, i := range []int{1, 3} {
		if o := a.Obstacles[i]; strings.Contains(o.Why, "signed") {
			t.Errorf("%+v", o)
		}
	}
}

func TestTheOverlapForStatus(t *testing.T) {
	last := date("2027-06-01")
	for at, over := range map[time.Time]bool{last.Add(-day): false, last.Add(day - 1): false, last.Add(day): true} {
		o, ok := keyend.OverlapAt("A", "C", last, at)
		if !ok || o.Over != over || !o.Until.Equal(last) || o.Key != "A" || o.ReplacedBy != "C" {
			t.Errorf("%s: %+v", at, o)
		}
	}
	if _, ok := keyend.OverlapAt("A", "C", time.Time{}, now); ok {
		t.Error("an overlap with no day")
	}
}
