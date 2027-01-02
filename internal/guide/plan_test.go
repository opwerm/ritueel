package guide_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/guide"
)

// everyPlan calls do with every goal, kind of key and place, with the other choices that change a plan.
func everyPlan(do func(guide.Answers)) {
	places := []guide.Place{guide.PlaceCards, guide.PlaceCloud, guide.PlaceFile}
	for _, g := range guide.Goals() {
		for _, w := range g.Keys {
			for _, place := range w.Places {
				for _, other := range places {
					for _, r := range guide.Requests() {
						for _, lost := range []string{"root-a", "root-b", "day-a", "sign-a"} {
							for _, yes := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
								do(guide.Answers{
									Goal: g.ID, Key: w.Key, Place: place, NewPlace: other, Below: other, Request: r.ID, Lost: lost,
									DailyCards: 1, OldKey: yes[0], Test: yes[1],
								})
							}
						}
					}
				}
			}
		}
	}
}

// Every goal, kind of key and place has a plan with steps, and every word of it can be shown.
func TestEveryPlaceHasAPlan(t *testing.T) {
	seen := map[string]bool{}
	kinds := map[guide.Kind]bool{}
	results := map[guide.ResultKind]bool{}
	groups := map[guide.GroupID]bool{}
	everyPlan(func(a guide.Answers) {
		p, err := guide.PlanOf(a)
		var refusal *guide.Refusal
		if errors.As(err, &refusal) {
			if refusal.Question != guide.AskLost {
				t.Errorf("%+v: %v", a, err)
			}
			return
		}
		if err != nil {
			t.Errorf("%+v: %v", a, err)
			return
		}
		seen[string(a.Goal)+" "+string(a.Key)+" "+string(a.Place)] = true
		_, expectErr := guide.Expect(a)
		// The list of a key for software has no step for a signing key in a locked file, and the one of a replaced root is for one
		// new root key, so the plan of the whole goal is not built.
		software := a.Goal == guide.GoalMakeSoftware && a.Below == guide.PlaceFile
		part := (software || a.Goal == guide.GoalReplace && a.Key == guide.KeyRoot) && a.Place == guide.PlaceCards
		if p.Built != (expectErr == nil && !part) || p.Built != (p.Why == "") {
			t.Errorf("%+v: built is %v, the reason %q and the list says %v", a, p.Built, p.Why, expectErr)
		}
		if p.Why != "" {
			sentence(t, "why", p.Why)
		}
		sentence(t, "who acts", p.Who)
		if len(p.Ready) == 0 || len(p.Steps) == 0 || len(p.Result) == 0 {
			t.Errorf("%+v: the plan has %d things to have ready, %d steps and %d lines", a, len(p.Ready), len(p.Steps), len(p.Result))
		}
		for _, r := range p.Ready {
			words(t, "a thing to have ready", r)
		}
		var before []string
		var order []guide.GroupID
		for _, s := range p.Steps {
			kinds[s.Kind] = true
			groups[s.Group] = true
			text, ok := guide.TextOf(s.Kind)
			if !ok || text.Title == "" {
				t.Errorf("%+v: %s has no words", a, s.ID)
			}
			if s.At != guide.AtYou && text.Safe == "" {
				t.Errorf("%s does not say what is safe after a stop", s.Kind)
			}
			if len(order) == 0 || order[len(order)-1] != s.Group {
				if s.Group == "" || slices.Contains(order, s.Group) {
					t.Errorf("%+v: %s is in the group %q after %q", a, s.ID, s.Group, order)
				}
				order = append(order, s.Group)
			}
			if slices.Contains(before, s.ID) {
				t.Errorf("%+v: the ID %s stands twice", a, s.ID)
			}
			for _, id := range s.After {
				if !slices.Contains(before, id) {
					t.Errorf("%+v: %s waits for %q", a, s.ID, id)
				}
			}
			before = append(before, s.ID)
			for _, c := range s.Cards {
				if c.Name == "" {
					t.Errorf("%+v: %s needs a card with no name", a, s.ID)
				}
			}
		}
		if len(order) > 5 {
			t.Errorf("%+v: the list has the groups %q", a, order)
		}
		for _, l := range p.Result {
			results[l.Kind] = true
			title(t, "the title of a line of the result", l.Title)
			sentence(t, "a line of the result", l.Text)
			if n := strings.Count(l.Text, ". ") + 1; n > 4 {
				t.Errorf("a line of the result has %d sentences: %q", n, l.Text)
			}
		}
	})
	for _, g := range guide.Goals() {
		for _, w := range g.Keys {
			for _, p := range w.Places {
				// a certificate root in a cloud key service or in a file has no card that could be lost
				if g.ID == guide.GoalLostCard && w.Key == guide.KeyRoot && p != guide.PlaceCards {
					continue
				}
				if !seen[string(g.ID)+" "+string(w.Key)+" "+string(p)] {
					t.Errorf("%s, %s, %s has no plan", g.ID, w.Key, p)
				}
			}
		}
	}
	for name, kind := range constants(t, ".", "Kind") {
		if !kinds[guide.Kind(kind)] {
			t.Errorf("no plan has a step of the kind %s", name)
		}
	}
	for name, kind := range constants(t, ".", "Result") {
		if !results[guide.ResultKind(kind)] {
			t.Errorf("no plan has a line of the kind %s", name)
		}
	}
	for _, g := range guide.Groups() {
		title(t, "a group", g.Title)
		if !groups[g.ID] {
			t.Errorf("no plan has the group %s", g.ID)
		}
	}
	for _, x := range guide.Texts() {
		if x.Safe != "" {
			sentence(t, string(x.Kind)+": what is safe", x.Safe)
		}
	}
}

// The answer of sluis is installed with the bundle, the root list and the first pins that ritueel wrote.
func TestSluisInstallsWithTheRootList(t *testing.T) {
	for _, r := range guide.Requests() {
		if r.ID != guide.RequestSluis {
			continue
		}
		for _, flag := range []string{"--ca-bundle ca-bundle.pem", "--root-list root-list.json", "--root-pin ROOTKEY"} {
			if !strings.Contains(r.Install.Type[0], flag) {
				t.Errorf("no %q in %q", flag, r.Install.Type[0])
			}
		}
		for _, word := range []string{"root-list.jws", "--root-pin once for each", "first pins"} {
			if !strings.Contains(r.Install.Text, word) {
				t.Errorf("no %q in %q", word, r.Install.Text)
			}
		}
	}
}

// The steps of signing an intermediate: for a plain request the person sets the limits in the place of the other wanted files.
func TestSignAnIntermediate(t *testing.T) {
	for _, r := range guide.Requests() {
		p, err := guide.PlanOf(guide.Answers{Goal: guide.GoalSignIntermediate, Place: guide.PlaceCards, Request: r.ID})
		if err != nil {
			t.Fatal(err)
		}
		var got []guide.Kind
		for _, s := range p.Steps {
			got = append(got, s.Kind)
		}
		want := []guide.Kind{guide.KindGetRequest, guide.KindWriteWanted, guide.KindCompareRequest, guide.KindSignIntermediate, guide.KindCheckResult, guide.KindPublish, guide.KindInstallAnswer}
		if r.ID != guide.RequestSluis {
			want[1] = guide.KindSetLimits
		}
		if !slices.Equal(got, want) || !p.Built {
			t.Errorf("%s: the steps are %q, built %v", r.ID, got, p.Built)
		}
		if r.Limits != (r.ID != guide.RequestSluis) {
			t.Errorf("%s: limits %v", r.ID, r.Limits)
		}
		// A program is either marked as not tried, or the words name the version and the day of the run with it (record 0024, rule 15).
		tried := r.ID != guide.RequestSluis
		named := strings.Contains(r.Tried, r.Title+" ") && strings.Contains(r.Tried, " December 2026")
		if (r.Mark == guide.NotTried) == tried || (r.Tried != "") != tried || named != tried {
			t.Errorf("%s: mark %q, tried %q", r.ID, r.Mark, r.Tried)
		}
		words(t, "title", r.Title)
		if r.Tried != "" {
			sentence(t, "tried", r.Tried)
		}
		for _, x := range []string{r.Summary, r.Get.Text, r.Install.Text} {
			sentence(t, string(r.ID), x)
		}
		// The app puts each command below the sentence that names it.
		for _, i := range []guide.Instruction{r.Get, r.Install} {
			if n := strings.Count(i.Text, guide.ThisCommand); n != len(i.Type) {
				t.Errorf("%s: %d sentences name a command, and there are %d: %q", r.ID, n, len(i.Type), i.Text)
			}
		}
		if r.Note != "" {
			sentence(t, "note", r.Note)
		}
		var asked []guide.QuestionID
		for _, q := range r.Asks {
			words(t, "question", q.Text)
			asked = append(asked, q.ID)
			if q.ID == guide.AskAllowedRanges && (q.Type != guide.TypeRangeList || q.Text != "IP addresses it may sign for (a range)") {
				t.Errorf("%s: the question of the ranges is %+v", r.ID, q)
			}
		}
		if limits := []guide.QuestionID{guide.AskAllowedNames, guide.AskAllowedRanges, guide.AskUse}; r.Limits && !slices.Equal(asked, limits) {
			t.Errorf("%s asks %q, want %q", r.ID, asked, limits)
		}
	}
	root, _ := guide.GoalOf(guide.GoalMakeRoot)
	if !slices.Equal(root.Next, []guide.GoalID{guide.GoalSignIntermediate}) {
		t.Errorf("after the root comes %q", root.Next)
	}
}

func TestNameCards(t *testing.T) {
	lost := guide.Answers{Goal: guide.GoalLostCard, Key: guide.KeyGPG, Place: guide.PlaceCards, DailyCards: 2, Lost: "root-a"}
	got, err := guide.NameCards(lost)
	if err != nil || got.NewRoot != "root-c" || !slices.Equal(got.NewDaily, []string{"day-c", "day-d"}) {
		t.Errorf("the names are %+v and the error %v", got, err)
	}
	lost.Lost = ""
	var r *guide.Refusal
	if got, err := guide.NameCards(lost); !errors.As(err, &r) || r.Question != guide.AskLost || len(got.Root) != 2 || len(got.Daily) != 2 {
		t.Errorf("without a lost card the names are %+v and the error %v", got, err)
	}
	bad := guide.Answers{Goal: guide.GoalMakeGPG, Place: guide.PlaceCards, Names: guide.Names{Root: []string{"anchor", "Spare"}}}
	if _, err := guide.NameCards(bad); !errors.As(err, &r) || r.Card != (guide.CardPlace{List: guide.ListRoot, At: 1}) {
		t.Errorf("a name in capitals gives %v", err)
	}
}
