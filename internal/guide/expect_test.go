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
		fmt.Fprintf(&b, "%s (%s", s.ID, s.Place)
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
		if !s.Built {
			fmt.Fprintf(&b, "  not built: %s\n", s.Why)
		}
	}
	return b.String()
}

func TestLists(t *testing.T) {
	const person, company = guide.WhoPerson, guide.WhoCompany
	for name, a := range map[string]guide.Answers{
		// docs/guides/main-keys-on-cards.md
		"person-old-key-two-root-cards-three-daily": {Goal: guide.GoalFirstKeys, Who: person, Root: guide.RootCards, OldKey: true, DailyCards: 3},
		// docs/guides/personal-openpgp.md
		"person-key-in-a-file": {Goal: guide.GoalFirstKeys, Who: person, Root: guide.RootFile, OldKey: true, DailyCards: 1},
		// docs/guides/company-root-on-two-cards.md
		"company-two-cards": {Goal: guide.GoalFirstKeys, Who: company, Root: guide.RootCards},
		// docs/guides/prepare-the-cloud-root.md
		"company-cloud-key": {Goal: guide.GoalFirstKeys, Who: company, Root: guide.RootCloud},
		// the part of both guides about a year later
		"renewal-person":  {Goal: guide.GoalRenewal, Who: person, Root: guide.RootCards},
		"renewal-company": {Goal: guide.GoalRenewal, Who: company, Root: guide.RootCards},
		// docs/guides/main-keys-on-cards.md, "A day card is lost"
		"lost-daily-card": {Goal: guide.GoalLostCard, Who: person, Root: guide.RootCards, DailyCards: 2, Lost: "day-a"},
		// docs/guides/lost-root-card.md, and "Make a new standby" of the guide of the main keys
		"lost-root-card-published": {Goal: guide.GoalLostCard, Who: person, Root: guide.RootCards, DailyCards: 1, Lost: "root-a"},
		"lost-root-card-standby":   {Goal: guide.GoalLostCard, Who: person, Root: guide.RootCards, DailyCards: 1, Lost: "root-b"},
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
	steps, err := guide.Expect(guide.Answers{Goal: guide.GoalRehearsal, Who: guide.WhoPerson, Root: guide.RootCards, OldKey: true, DailyCards: 1})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"adopt", "adopt-card", "adopt-card", "make-main-key", "set-card-secret", "bind-subkey", "make-encryption-key", "load-encryption-key"}
	if got := changes(steps); !slices.Equal(got, want) {
		t.Errorf("the changes are %q, want %q", got, want)
	}
}

func TestRefusals(t *testing.T) {
	first := guide.Answers{Goal: guide.GoalFirstKeys, Who: guide.WhoPerson, Root: guide.RootCards}
	lost := guide.Answers{Goal: guide.GoalLostCard, Who: guide.WhoPerson, Root: guide.RootCards, DailyCards: 1}
	for name, c := range map[string]struct {
		from   guide.Answers
		change func(*guide.Answers)
		want   guide.QuestionID
	}{
		"no goal":                              {first, func(a *guide.Answers) { a.Goal = "" }, ""},
		"no owner":                             {first, func(a *guide.Answers) { a.Who = "" }, guide.AskWho},
		"no place":                             {first, func(a *guide.Answers) { a.Root = "stone" }, guide.AskRoot},
		"a company in a file":                  {first, func(a *guide.Answers) { a.Who, a.Root = guide.WhoCompany, guide.RootFile }, guide.AskRoot},
		"an old key on the cards of a company": {first, func(a *guide.Answers) { a.Who, a.OldKey = guide.WhoCompany, true }, guide.AskOldKey},
		"fewer than no daily card":             {first, func(a *guide.Answers) { a.DailyCards = -1 }, guide.AskDailyCards},
		"ten daily cards":                      {first, func(a *guide.Answers) { a.DailyCards = 10 }, guide.AskDailyCards},
		"one more than nine":                   {first, func(a *guide.Answers) { a.Goal, a.DailyCards = guide.GoalDailyCard, 9 }, guide.AskDailyCards},
		"a name in capitals":                   {first, func(a *guide.Answers) { a.Names.Root = []string{"Root", "root-b"} }, guide.AskNames},
		"one name for two cards":               {first, func(a *guide.Answers) { a.Names.Root = []string{"one", "one"} }, guide.AskNames},
		"a name for one of two root cards":     {first, func(a *guide.Answers) { a.Names.Root = []string{"one"} }, guide.AskNames},
		"a name for a card that nobody needs":  {first, func(a *guide.Answers) { a.Names.NewRoot = "one" }, guide.AskNames},
		"a name of 51 characters for a company": {first, func(a *guide.Answers) {
			a.Who, a.Names.Root = guide.WhoCompany, []string{strings.Repeat("a", 51), "b"}
		}, guide.AskNames},
		"no lost card":                    {lost, func(*guide.Answers) {}, guide.AskLost},
		"a lost card that nobody has":     {lost, func(a *guide.Answers) { a.Lost = "day-b" }, guide.AskLost},
		"a lost root card of a key file":  {lost, func(a *guide.Answers) { a.Root, a.Lost = guide.RootFile, "root-a" }, guide.AskLost},
		"a lost daily card, and none was": {lost, func(a *guide.Answers) { a.DailyCards, a.Lost = 0, "day-a" }, guide.AskLost},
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

func TestNames(t *testing.T) {
	steps, err := guide.Expect(guide.Answers{
		Goal: guide.GoalLostCard, Who: guide.WhoPerson, Root: guide.RootCards, DailyCards: 2, Lost: "safe", Test: true,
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
		for _, who := range []guide.Who{guide.WhoPerson, guide.WhoCompany} {
			for _, root := range []guide.Root{guide.RootCards, guide.RootCloud, guide.RootFile, guide.RootCardsAndCloud} {
				for _, old := range yesNo {
					for _, test := range yesNo {
						for daily := 0; daily <= guide.MaxDailyCards; daily++ {
							for _, lost := range []string{"", "root-a", "root-b", "day-a", "day-i"} {
								do(guide.Answers{Goal: g.ID, Who: who, Root: root, OldKey: old, Test: test, DailyCards: daily, Lost: lost})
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
			if !errors.As(err, &r) {
				t.Errorf("%+v: the error is no refusal: %v", a, err)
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
	for name, kind := range constants(t, ".", "Kind") {
		if !kinds[guide.Kind(kind)] {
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
		if len(before) > 0 && len(s.After) == 0 && s.Place != guide.PlaceYou {
			return fmt.Errorf("%s waits for nothing", s.ID)
		}
		before = append(before, s.ID)
		you := s.Place == guide.PlaceYou
		text, known := guide.TextOf(s.Kind)
		switch {
		case !known || text.Title == "":
			return fmt.Errorf("%s has no words", s.ID)
		case s.State != "":
			return fmt.Errorf("%s has the state %s", s.ID, s.State)
		case s.Built != (s.Why == ""):
			return fmt.Errorf("%s: built is %v and the reason is %q", s.ID, s.Built, s.Why)
		case you && (!s.Built || s.Change != "" || len(s.Cards) > 0):
			return fmt.Errorf("%s is a step of the person and says something of the engine", s.ID)
		case !you && s.Built != (s.Command != ""):
			return fmt.Errorf("%s: built is %v and the command is %q", s.ID, s.Built, s.Command)
		case !you && a.Root != guide.RootCards && a.Root != guide.RootFile && s.Built:
			return fmt.Errorf("%s says that a step with a cloud key is built", s.ID)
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
		asked := func(id guide.QuestionID) bool {
			return slices.ContainsFunc(goal.Asks, func(q guide.Question) bool { return q.ID == id })
		}
		plain := a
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

// Practice does the same ceremonies as the real thing, and publishes nothing.
func TestRehearsal(t *testing.T) {
	a := guide.Answers{Goal: guide.GoalRehearsal, Who: guide.WhoPerson, Root: guide.RootCards, OldKey: true, DailyCards: 2}
	practice, err := guide.Expect(a)
	if err != nil {
		t.Fatal(err)
	}
	a.Goal = guide.GoalFirstKeys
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
