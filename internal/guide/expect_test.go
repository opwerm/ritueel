package guide_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

// show writes a list as the files of testdata/lists have it: one block for each step.
func show(steps []guide.Step) string {
	var b strings.Builder
	for _, s := range steps {
		fmt.Fprintf(&b, "%s (%s", s.ID, s.At)
		if s.Change != "" {
			fmt.Fprintf(&b, ", %s", s.Change)
		}
		b.WriteString(")\n")
		if s.Bundle != "" {
			fmt.Fprintf(&b, "  bundle: %s\n", s.Bundle)
		}
		if len(s.After) > 0 {
			fmt.Fprintf(&b, "  after: %s\n", strings.Join(s.After, ", "))
		}
		for _, p := range []guide.Presence{guide.PresenceIn, guide.PresenceOneOf, guide.PresenceOut} {
			var names []string
			for _, c := range s.Cards {
				if c.Presence == p {
					names = append(names, c.Name)
				}
			}
			if len(names) > 0 {
				fmt.Fprintf(&b, "  %s: %s\n", p, strings.Join(names, ", "))
			}
		}
		if s.NoOthers {
			b.WriteString("  no other card\n")
		}
		if s.Command != "" {
			fmt.Fprintf(&b, "  run: %s\n", s.Command)
		}
	}
	return b.String()
}

func TestLists(t *testing.T) {
	const gpg, root, cards = guide.KeyGPG, guide.KeyRoot, guide.PlaceCards
	for name, a := range map[string]guide.Answers{
		// docs/guides/main-keys-on-cards.md
		"person-old-key-two-root-cards-three-daily": {Goal: guide.GoalMakeGPG, Place: cards, OldKey: true, DailyCards: 3},
		// the same page, "With no key before"
		"person-no-old-key-two-root-cards-one-daily": {Goal: guide.GoalMakeGPG, Place: cards, DailyCards: 1},
		// docs/guides/personal-openpgp.md
		"person-key-in-a-file": {Goal: guide.GoalMakeGPG, Place: guide.PlaceFile, OldKey: true, DailyCards: 1},
		// docs/reference/bundle.md, "A key for software": the signing card of the answers has no step, because the signing key is not built
		"software-two-cards": {Goal: guide.GoalMakeSoftware, Place: cards, Below: cards},
		// docs/guides/company-root-on-two-cards.md
		"company-two-cards": {Goal: guide.GoalMakeRoot, Place: cards},
		// docs/reference/kms-root.md
		"company-cloud":         {Goal: guide.GoalMakeRoot, Place: guide.PlaceCloud},
		"renewal-company-cloud": {Goal: guide.GoalRenew, Key: root, Place: guide.PlaceCloud},
		// the part of both guides about a year later
		"renewal-person":     {Goal: guide.GoalRenew, Key: gpg, Place: cards},
		"renewal-company":    {Goal: guide.GoalRenew, Key: root, Place: cards},
		"renewal-key-file":   {Goal: guide.GoalRenew, Key: gpg, Place: guide.PlaceFile},
		"renewal-software":   {Goal: guide.GoalRenew, Key: guide.KeySoftware, Place: cards},
		"intermediate":       {Goal: guide.GoalSignIntermediate, Place: cards, Request: guide.RequestSluis},
		"intermediate-cloud": {Goal: guide.GoalSignIntermediate, Place: guide.PlaceCloud, Request: guide.RequestSluis},
		// docs/reference/hand-off-contract.md, "Plain requests"
		"intermediate-plain":       {Goal: guide.GoalSignIntermediate, Place: cards, Request: guide.RequestOpenBao},
		"intermediate-plain-cloud": {Goal: guide.GoalSignIntermediate, Place: guide.PlaceCloud, Request: guide.RequestOpenBao},
		// docs/guides/main-keys-on-cards.md, "A day card is lost"
		"lost-daily-card": {Goal: guide.GoalLostCard, Key: gpg, Place: cards, DailyCards: 2, Lost: "day-a"},
		// docs/guides/lost-root-card.md, and "Make a new standby" of the guide of the main keys
		"lost-root-card-published": {Goal: guide.GoalLostCard, Key: gpg, Place: cards, DailyCards: 1, Lost: "root-a"},
		"lost-root-card-standby":   {Goal: guide.GoalLostCard, Key: gpg, Place: cards, DailyCards: 1, Lost: "root-b"},
		"lost-root-card-company":   {Goal: guide.GoalLostCard, Key: guide.KeyRoot, Place: cards, Lost: "root-a"},
		// docs/guides/rotate-a-key.md, "Rotate a root"
		"replaced-root-key": {Goal: guide.GoalReplace, Key: root, Place: cards, NewPlace: cards},
	} {
		t.Run(name, func(t *testing.T) {
			steps, err := guide.Expect(a)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", "lists", name+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			if got := show(steps); got != string(want) {
				t.Errorf("the list is not the one of the file. It is:\n%s", got)
			}
		})
	}
}

// changes are the words of the engine in the order of the list.
func changes(steps []guide.Step) []string {
	var out []string
	for _, s := range steps {
		if s.Change != "" {
			out = append(out, s.Change)
		}
	}
	return out
}

// The ceremonies of a whole move with one daily card, in the order in which the engine did them on real cards with a test key, up to its words
// "nothing to apply".
func TestOrderOfARunOnRealCards(t *testing.T) {
	steps, err := guide.Expect(guide.Answers{Goal: guide.GoalPractise, Key: guide.KeyGPG, Place: guide.PlaceCards, OldKey: true, DailyCards: 1})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"adopt", "adopt-card", "adopt-card", "make-main-key", "set-card-secret", "bind-subkey", "make-encryption-key", "load-encryption-key"}
	if got := changes(steps); !slices.Equal(got, want) {
		t.Errorf("the changes are %q, want %q", got, want)
	}
}

func TestRefusals(t *testing.T) {
	first := guide.Answers{Goal: guide.GoalMakeGPG, Place: guide.PlaceCards, OldKey: true}
	root := guide.Answers{Goal: guide.GoalMakeRoot, Place: guide.PlaceCards}
	lost := guide.Answers{Goal: guide.GoalLostCard, Key: guide.KeyGPG, Place: guide.PlaceCards, DailyCards: 1}
	for name, c := range map[string]struct {
		from   guide.Answers
		change func(*guide.Answers)
		want   guide.QuestionID
	}{
		"no goal":                             {first, func(a *guide.Answers) { a.Goal = "" }, ""},
		"no kind of key":                      {lost, func(a *guide.Answers) { a.Key = "" }, guide.AskKey},
		"a key that the goal is not about":    {first, func(a *guide.Answers) { a.Goal, a.Key = guide.GoalPractise, guide.KeySoftware }, guide.AskKey},
		"no place":                            {first, func(a *guide.Answers) { a.Place = "stone" }, guide.AskPlace},
		"fewer than no day-to-day card":       {first, func(a *guide.Answers) { a.DailyCards = -1 }, guide.AskDailyCards},
		"ten day-to-day cards":                {first, func(a *guide.Answers) { a.DailyCards = 10 }, guide.AskDailyCards},
		"one more than nine":                  {first, func(a *guide.Answers) { a.Goal, a.DailyCards = guide.GoalAddCard, 9 }, guide.AskDailyCards},
		"a name in capitals":                  {first, func(a *guide.Answers) { a.Names.Root = []string{"Root", "root-b"} }, guide.AskNames},
		"one name for two cards":              {first, func(a *guide.Answers) { a.Names.Root = []string{"one", "one"} }, guide.AskNames},
		"a name for one of two root cards":    {first, func(a *guide.Answers) { a.Names.Root = []string{"one"} }, guide.AskNames},
		"a name for a card that nobody needs": {first, func(a *guide.Answers) { a.Names.NewRoot = "one" }, guide.AskNames},
		"a name of 51 characters for a root": {root, func(a *guide.Answers) {
			a.Names.Root = []string{strings.Repeat("a", 51), "b"}
		}, guide.AskNames},
		"no lost card":                     {lost, func(*guide.Answers) {}, guide.AskLost},
		"a lost card that nobody has":      {lost, func(a *guide.Answers) { a.Lost = "day-b" }, guide.AskLost},
		"a lost day-to-day card, none was": {lost, func(a *guide.Answers) { a.DailyCards, a.Lost = 0, "day-a" }, guide.AskLost},
	} {
		t.Run(name, func(t *testing.T) {
			a := c.from
			c.change(&a)
			steps, err := guide.Expect(a)
			var r *guide.Refusal
			if !errors.As(err, &r) || steps != nil {
				t.Fatalf("the answers give %d steps and the error %v, want a refusal", len(steps), err)
			}
			if r.Question != c.want {
				t.Errorf("the refusal is of the question %q, want %q", r.Question, c.want)
			}
			sentence(t, "the refusal", r.Error())
		})
	}
}

// What is not built gives no list, and says so.
func TestNotBuilt(t *testing.T) {
	const gpg, root, soft = guide.KeyGPG, guide.KeyRoot, guide.KeySoftware
	const cards, cloud, file = guide.PlaceCards, guide.PlaceCloud, guide.PlaceFile
	for name, a := range map[string]guide.Answers{
		"a first key in a file, no old one":    {Goal: guide.GoalMakeGPG, Place: file},
		"a practice in a file, no old key":     {Goal: guide.GoalPractise, Key: gpg, Place: file},
		"a GPG key in the cloud":               {Goal: guide.GoalMakeGPG, Place: cloud, OldKey: true},
		"a practice of a root in the cloud":    {Goal: guide.GoalPractise, Key: root, Place: cloud},
		"a renewal of a GPG key in the cloud":  {Goal: guide.GoalRenew, Key: gpg, Place: cloud},
		"a real root in a locked file":         {Goal: guide.GoalMakeRoot, Place: file},
		"a key for software in the cloud":      {Goal: guide.GoalMakeSoftware, Place: cloud, Below: cloud},
		"a key for software in a locked file":  {Goal: guide.GoalMakeSoftware, Place: file, Below: cards},
		"an intermediate, the root in a file":  {Goal: guide.GoalSignIntermediate, Place: file, Request: guide.RequestSluis},
		"a plain request, the root in a file":  {Goal: guide.GoalSignIntermediate, Place: file, Request: guide.RequestOpenBao},
		"a day-to-day card, cloud":             {Goal: guide.GoalAddCard, Place: cloud},
		"a renewal of test root files":         {Goal: guide.GoalRenew, Key: root, Place: file, Test: true},
		"a renewal of a software key, file":    {Goal: guide.GoalRenew, Key: soft, Place: file},
		"a key that is replaced":               {Goal: guide.GoalReplace, Key: gpg, Place: cards},
		"a root key that goes to the cloud":    {Goal: guide.GoalReplace, Key: root, Place: cards, NewPlace: cloud},
		"a root key in the cloud, replaced":    {Goal: guide.GoalReplace, Key: root, Place: cloud, NewPlace: cloud},
		"a key that is ended":                  {Goal: guide.GoalEnd, Key: root, Place: cards},
		"a public key that is published":       {Goal: guide.GoalPublish, Key: gpg},
		"a lost card, the key in a file":       {Goal: guide.GoalLostCard, Key: gpg, Place: file, DailyCards: 1, Lost: "day-a"},
		"a lost card of a key for my software": {Goal: guide.GoalLostCard, Key: soft, Place: cards, Lost: "root-a"},
	} {
		t.Run(name, func(t *testing.T) {
			steps, err := guide.Expect(a)
			var n *guide.NotBuilt
			if !errors.As(err, &n) || steps != nil {
				t.Fatalf("the answers give %d steps and the error %v, want not built", len(steps), err)
			}
			sentence(t, "the words", n.Error())
			if !strings.Contains(n.Error(), "not built") || n.Goal != a.Goal {
				t.Errorf("the error is %q for the goal %q", n.Error(), n.Goal)
			}
			if g, ok := guide.GoalOf(a.Goal); !ok || len(g.Asks) == 0 {
				t.Error("the goal has no questions")
			}
		})
	}
}

// Test keys of a certificate root can be made in files.
func TestTestRootInFiles(t *testing.T) {
	steps, err := guide.Expect(guide.Answers{Goal: guide.GoalMakeRoot, Place: guide.PlaceFile, Test: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := changes(steps); !slices.Equal(got, []string{"create"}) {
		t.Errorf("the changes are %q", got)
	}
}

func TestNames(t *testing.T) {
	steps, err := guide.Expect(guide.Answers{
		Goal: guide.GoalLostCard, Key: guide.KeyGPG, Place: guide.PlaceCards, DailyCards: 2, Lost: "safe", Test: true,
		Names: guide.Names{Root: []string{"safe", "root-a"}, NewDaily: []string{"day-a", "pocket"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range steps {
		if s.Card != "" {
			got = append(got, s.ID)
		}
	}
	// the usual names go on after those that are taken: the new root card is root-b, and the daily cards in use are day-b and day-c
	want := []string{
		"revoke-main-key:safe", "set-up-daily-card:day-a", "make-daily-keys:day-a", "set-up-daily-card:pocket", "make-daily-keys:pocket",
		"load-encryption-key:day-a", "load-encryption-key:pocket", "adopt-root-card:root-b", "make-standby:root-b",
	}
	if !slices.Equal(got, want) {
		t.Errorf("the steps about a card are %q, want %q", got, want)
	}
	last := steps[len(steps)-3]
	if last.Kind != guide.KindMakeStandby || !slices.Contains(last.Cards, guide.CardNeed{Name: "day-c", Presence: guide.PresenceOut}) {
		t.Errorf("the cards of %s are %v, want day-c among those that are out", last.ID, last.Cards)
	}
	for _, s := range steps {
		if slices.ContainsFunc(s.Cards, func(c guide.CardNeed) bool { return c.Name == "safe" }) {
			t.Errorf("%s asks for the lost card or forbids it", s.ID)
		}
	}
}

// everyAnswer calls do with every set of answers that the questions allow, and with some that they do not.
func everyAnswer(do func(guide.Answers)) {
	yesNo := []bool{false, true}
	for _, g := range guide.Goals() {
		var request guide.RequestID
		if g.ID == guide.GoalSignIntermediate {
			request = guide.RequestSluis
		}
		for _, key := range []guide.KeyType{"", guide.KeyGPG, guide.KeyRoot, guide.KeySoftware} {
			for _, place := range []guide.Place{guide.PlaceCards, guide.PlaceCloud, guide.PlaceFile} {
				for _, old := range yesNo {
					for _, test := range yesNo {
						for daily := 0; daily <= guide.MaxDailyCards; daily++ {
							for _, lost := range []string{"", "root-a", "root-b", "day-a", "day-i"} {
								do(guide.Answers{Goal: g.ID, Key: key, Place: place, NewPlace: guide.PlaceCards, OldKey: old, Test: test, DailyCards: daily, Lost: lost, Request: request})
							}
						}
					}
				}
			}
		}
	}
}

func TestEveryAnswer(t *testing.T) {
	lists, kinds := 0, map[guide.Kind]bool{}
	everyAnswer(func(a guide.Answers) {
		steps, err := guide.Expect(a)
		if err != nil {
			var r *guide.Refusal
			var n *guide.NotBuilt
			if (!errors.As(err, &r) && !errors.As(err, &n)) || steps != nil {
				t.Errorf("%+v: the error is no refusal and no not built, or has steps: %v", a, err)
			}
			return
		}
		lists++
		for _, s := range steps {
			kinds[s.Kind] = true
		}
		if err := sound(a, steps); err != nil {
			t.Errorf("%+v: %v", a, err)
		}
	})
	if lists == 0 {
		t.Fatal("no answers give a list")
	}
	// the kinds of the screens stand only in plans of what is not built: see TestEveryPlaceHasAPlan
	screens := guide.ScreenTexts()
	for name, kind := range constants(t, ".", "Kind") {
		if !kinds[guide.Kind(kind)] && !slices.ContainsFunc(screens, func(x guide.StepText) bool { return x.Kind == guide.Kind(kind) }) {
			t.Errorf("no list has a step of the kind %s", name)
		}
	}
}

// sound returns what is wrong with a list.
func sound(a guide.Answers, steps []guide.Step) error {
	if len(steps) == 0 {
		return errors.New("the list is empty")
	}
	var before []string
	for _, s := range steps {
		if slices.Contains(before, s.ID) {
			return fmt.Errorf("the ID %s stands twice", s.ID)
		}
		// each step waits for steps before it only, so there is no cycle
		for i, id := range s.After {
			if !slices.Contains(before, id) || slices.Contains(s.After[:i], id) {
				return fmt.Errorf("%s waits for %q, which is not one step before it", s.ID, id)
			}
		}
		if len(before) > 0 && len(s.After) == 0 && s.At != guide.AtYou {
			return fmt.Errorf("%s waits for nothing", s.ID)
		}
		before = append(before, s.ID)
		you := s.At == guide.AtYou
		text, known := guide.TextOf(s.Kind)
		switch {
		case !known || text.Title == "":
			return fmt.Errorf("%s has no words", s.ID)
		case s.State != "":
			return fmt.Errorf("%s has the state %s", s.ID, s.State)
		case you && (s.Change != "" || len(s.Cards) > 0):
			return fmt.Errorf("%s is a step of the person and says something of the engine", s.ID)
		case !you && s.Command == "":
			return fmt.Errorf("%s is a step of the engine with no command", s.ID)
		case a.Place == guide.PlaceCloud && a.Goal != guide.GoalMakeRoot && a.Goal != guide.GoalSignIntermediate && (a.Goal != guide.GoalRenew || a.Key != guide.KeyRoot):
			return fmt.Errorf("%s stands in a list with a key in the cloud, which is not built", s.ID)
		case a.Place == guide.PlaceCloud && len(s.Cards) > 0:
			return fmt.Errorf("%s needs a card for a key in the cloud", s.ID)
		}
		for i, c := range s.Cards {
			if slices.ContainsFunc(s.Cards[:i], func(o guide.CardNeed) bool { return o.Name == c.Name }) {
				return fmt.Errorf("%s names the card %s twice", s.ID, c.Name)
			}
			if c.Presence == guide.PresenceOut && !s.NoOthers {
				return fmt.Errorf("%s forbids the card %s and allows others", s.ID, c.Name)
			}
		}
	}

	var done []string
	for range steps {
		var next []string
		for _, s := range guide.Mark(steps, done) {
			if s.State == guide.StateNext {
				next = append(next, s.ID)
			}
		}
		if len(next) != 1 {
			return fmt.Errorf("after %q the next steps are %q, want exactly one", done, next)
		}
		done = append(done, next[0])
	}
	for _, s := range guide.Mark(steps, done) {
		if s.State != guide.StateDone {
			return fmt.Errorf("%s is never reached", s.ID)
		}
	}
	return nil
}

// An answer that the goal does not ask for changes nothing.
func TestAnswersThatAreNotAsked(t *testing.T) {
	everyAnswer(func(a guide.Answers) {
		goal, _ := guide.GoalOf(a.Goal)
		key := a.Key
		if len(goal.Keys) == 1 {
			key = goal.Keys[0].Key
		}
		asked := func(id guide.QuestionID) bool {
			return slices.ContainsFunc(goal.Questions(key), func(q guide.Question) bool { return q.ID == id })
		}
		plain := a
		plain.Below = guide.PlaceCloud // no list reads it yet
		if !asked(guide.AskNewPlace) {
			plain.NewPlace = guide.PlaceFile
		}
		if !asked(guide.AskKey) {
			plain.Key = ""
		}
		if !asked(guide.AskOldKey) {
			plain.OldKey = false
		}
		if !asked(guide.AskDailyCards) {
			plain.DailyCards = 0
		}
		if !asked(guide.AskTest) {
			plain.Test = false
		}
		if !asked(guide.AskLost) {
			plain.Lost = ""
		}
		got, err := guide.Expect(a)
		want, wantErr := guide.Expect(plain)
		if !reflect.DeepEqual(got, want) || (err == nil) != (wantErr == nil) {
			t.Errorf("%+v: an answer that the goal does not ask for changes the list", a)
		}
	})
}

// A person with no old key gets no step and no word of a command about one (record 0027), for real and as practice.
func TestAFirstKeyNamesNoOldKey(t *testing.T) {
	old := []guide.Kind{guide.KindExportOldKey, guide.KindMakeTestKey, guide.KindAdoptOldKey, guide.KindKeepKeyFolder}
	want := []string{"adopt-card", "adopt-card", "make-main-key", "set-card-secret", "bind-subkey", "make-encryption-key", "load-encryption-key"}
	for goal, start := range map[guide.GoalID]string{
		guide.GoalMakeGPG:  "ritueel new --template personal --no-earlier-key DIR",
		guide.GoalPractise: "ritueel new --template personal --no-earlier-key --test-root DIR",
	} {
		steps, err := guide.Expect(guide.Answers{Goal: goal, Key: guide.KeyGPG, Place: guide.PlaceCards, DailyCards: 1})
		if err != nil {
			t.Fatal(err)
		}
		if got := changes(steps); !slices.Equal(got, want) {
			t.Errorf("%s: the changes are %q, want %q", goal, got, want)
		}
		for _, s := range steps {
			if slices.Contains(old, s.Kind) || strings.Contains(s.Command, "--key-dir") || strings.Contains(s.Command, "--import") {
				t.Errorf("%s has the step %s with the command %q", goal, s.ID, s.Command)
			}
			if s.Kind == guide.KindStartBundle && s.Command != start {
				t.Errorf("%s starts with %q, want %q", goal, s.Command, start)
			}
		}
	}
}

// Practice does the same ceremonies as the real thing, and publishes nothing.
func TestRehearsal(t *testing.T) {
	a := guide.Answers{Goal: guide.GoalPractise, Key: guide.KeyGPG, Place: guide.PlaceCards, OldKey: true, DailyCards: 2}
	practice, err := guide.Expect(a)
	if err != nil {
		t.Fatal(err)
	}
	a.Goal = guide.GoalMakeGPG
	first, err := guide.Expect(a)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changes(practice), changes(first); !slices.Equal(got, want) {
		t.Errorf("the changes of the practice are %q, want %q", got, want)
	}
	for _, s := range practice {
		if slices.Contains([]guide.Kind{guide.KindPublish, guide.KindExportOldKey, guide.KindStoreCards, guide.KindRehearse}, s.Kind) {
			t.Errorf("the practice has the step %s", s.ID)
		}
	}
}
