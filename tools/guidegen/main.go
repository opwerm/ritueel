// Command guidegen writes what the screens of the app know about goals and steps, from package guide: the goals with their questions, the words of
// every kind of step, and for every set of answers with at most three day-to-day cards what to have ready, the steps with their touches and the
// result. The screens have no sentence and no step of their own.
//
// It writes ui/src/guide/lists.json, the same for the same source. It is a Catalogue of proto/ritueel/local/v1alpha1/guide_service.proto in the JSON
// of Protobuf. In the place of the name of a card stands a slot in braces, for example {root-1}, because the screens put in the names that the person
// chose.
//
// Usage, at the root of the repository: guidegen, or guidegen --check, which writes nothing and fails when the file is not what it would write.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/guide"
)

const usage = "usage: guidegen [--check] [--root DIR]"

// listsFile is the file that is written, as a path under the root of the repository.
const listsFile = "ui/src/guide/lists.json"

// maxDaily is the largest number of day-to-day cards that the file has lists for.
const maxDaily = 3

const about = "Made by tools/guidegen from internal/guide (just guide-gen). Do not edit."

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "guidegen:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("guidegen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	check := fs.Bool("check", false, "write nothing and fail on a difference")
	root := fs.String("root", ".", "the root of the repository")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New(usage)
	}
	c, err := collect()
	if err != nil {
		return err
	}
	data, err := c.lists()
	if err != nil {
		return err
	}
	path := filepath.Join(*root, listsFile)
	if *check {
		old, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if !bytes.Equal(old, data) {
			return fmt.Errorf("%s is not what internal/guide gives. Run just guide-gen", listsFile)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "wrote %s: %d sets of answers, %d lists, %d without a list\n", listsFile, len(c.sets)+len(c.refused), len(c.plans.items), len(c.refused))
	return err
}

// plan is a list of one or more sets of answers. Its steps and lines are places in the shared ones.
type plan struct {
	Names  guide.Names `json:"names"`
	Ready  []string    `json:"ready"`
	Steps  []int       `json:"steps"`
	Result []int       `json:"result"`
	Who    string      `json:"who"`
	Built  bool        `json:"built"`
	Why    string      `json:"why,omitempty"`
}

// refusal is what is said to a set of answers that no list is made for.
type refusal struct {
	Question guide.QuestionID `json:"question,omitempty"`
	Message  string           `json:"message"`
}

// shared holds each different value once.
type shared struct {
	items []json.RawMessage
	at    map[string]int
}

// add returns the place of the value.
func (s *shared) add(v any) (int, error) {
	data, err := encode(v)
	if err != nil {
		return 0, err
	}
	if i, ok := s.at[string(data)]; ok {
		return i, nil
	}
	if s.at == nil {
		s.at = map[string]int{}
	}
	s.at[string(data)] = len(s.items)
	s.items = append(s.items, data)
	return len(s.items) - 1, nil
}

// encode is the JSON of a value on one line. It keeps the characters of a command as they are.
func encode(v any) (json.RawMessage, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// catalogue is everything that the file holds.
type catalogue struct {
	goals, texts, groups, requests shared
	steps, lines, plans, refusals  shared
	sets, refused                  map[string]int
}

func collect() (*catalogue, error) {
	c := &catalogue{sets: map[string]int{}, refused: map[string]int{}}
	for _, g := range guide.Goals() {
		if _, err := c.goals.add(g); err != nil {
			return nil, err
		}
	}
	for _, t := range guide.Texts() {
		if _, err := c.texts.add(t); err != nil {
			return nil, err
		}
	}
	for _, g := range guide.Groups() {
		if _, err := c.groups.add(g); err != nil {
			return nil, err
		}
	}
	for _, r := range guide.Requests() {
		if _, err := c.requests.add(r); err != nil {
			return nil, err
		}
	}
	for _, g := range guide.Goals() {
		for _, way := range g.Keys {
			for _, a := range answerSets(g, way.Key) {
				if err := c.answer(a); err != nil {
					return nil, fmt.Errorf("%s: %w", setKey(a), err)
				}
			}
		}
	}
	return c, nil
}

// answerSets are the sets of answers of a goal with one kind of key: every answer to every question that the goal asks.
func answerSets(g guide.Goal, key guide.KeyType) []guide.Answers {
	sets := []guide.Answers{{Goal: g.ID, Key: key}}
	// vary makes of each set one for each of the n answers.
	vary := func(n int, set func(a *guide.Answers, i int)) {
		var out []guide.Answers
		for _, a := range sets {
			for i := range n {
				b := a
				set(&b, i)
				out = append(out, b)
			}
		}
		sets = out
	}
	lost := false
	for _, q := range g.Questions(key) {
		choice := func(i int) string { return q.Choices[i].ID }
		switch q.ID {
		case guide.AskPlace:
			vary(len(q.Choices), func(a *guide.Answers, i int) { a.Place = guide.Place(choice(i)) })
		case guide.AskNewPlace:
			vary(len(q.Choices), func(a *guide.Answers, i int) { a.NewPlace = guide.Place(choice(i)) })
		case guide.AskBelow:
			vary(len(q.Choices), func(a *guide.Answers, i int) { a.Below = guide.Place(choice(i)) })
		case guide.AskRequest:
			vary(len(q.Choices), func(a *guide.Answers, i int) { a.Request = guide.RequestID(choice(i)) })
		case guide.AskOldKey:
			vary(2, func(a *guide.Answers, i int) { a.OldKey = i == 1 })
		case guide.AskTest:
			vary(2, func(a *guide.Answers, i int) { a.Test = i == 1 })
		case guide.AskDailyCards:
			vary(maxDaily+1, func(a *guide.Answers, i int) { a.DailyCards = i })
		case guide.AskLost:
			lost = true
		}
	}
	if !lost {
		return sets
	}
	// which cards can be lost depends on the other answers, so this comes last
	var out []guide.Answers
	for _, a := range sets {
		// without a lost card, the names come with the refusal
		names, _ := guide.NameCards(a)
		cards := slices.Concat([]string{""}, names.Root, names.Daily)
		if a.Key == guide.KeySoftware && a.Below == guide.PlaceCards {
			cards = append(cards, "sign-a")
		}
		for _, card := range cards {
			b := a
			b.Lost = card
			out = append(out, b)
		}
	}
	return out
}

// setKey names a set of answers in the file: goal|key|place|new_place|below|request|old_key|daily_cards|test|lost.
func setKey(a guide.Answers) string {
	yes := map[bool]string{true: "y", false: "n"}
	return strings.Join([]string{
		string(a.Goal), string(a.Key), string(a.Place), string(a.NewPlace), string(a.Below), string(a.Request),
		yes[a.OldKey], strconv.Itoa(a.DailyCards), yes[a.Test], a.Lost,
	}, "|")
}

// slotted gives every card of the answers a name that stands for a slot, and returns what puts the slots in.
func slotted(a guide.Answers) (guide.Answers, *strings.Replacer, error) {
	names, err := guide.NameCards(a)
	if err != nil {
		return a, nil, err
	}
	var pairs []string
	lost := a.Lost
	slot := func(card, name string) string {
		stand := "slot-" + name
		pairs = append(pairs, stand, "{"+name+"}")
		if card == a.Lost {
			lost = stand
		}
		return stand
	}
	list := func(cards []string, name string) []string {
		var out []string
		for i, card := range cards {
			out = append(out, slot(card, name+"-"+strconv.Itoa(i+1)))
		}
		return out
	}
	s := guide.Names{
		Root: list(names.Root, "root"), Daily: list(names.Daily, "daily"), NewDaily: list(names.NewDaily, "new-daily"),
		NewPair: list(names.NewPair, "pair"), Signing: list(names.Signing, "sign"),
	}
	if names.NewRoot != "" {
		s.NewRoot = slot(names.NewRoot, "new-root")
	}
	a.Names, a.Lost = s, lost
	return a, strings.NewReplacer(pairs...), nil
}

// answer adds what package guide says to one set of answers.
func (c *catalogue) answer(a guide.Answers) error {
	named, slots, err := slotted(a)
	var p guide.Plan
	if err == nil {
		p, err = guide.PlanOf(named)
	}
	var no *guide.Refusal
	if errors.As(err, &no) {
		key := setKey(a)
		if a.Lost != "" {
			return fmt.Errorf("a card that can be lost has no list: %w", err)
		}
		c.refused[key], err = c.refusals.add(refusal{no.Question, no.Msg})
		return err
	}
	if err != nil {
		return err
	}

	// put puts the slots into a value, through its JSON.
	put := func(s *shared, v any) (int, error) {
		data, err := encode(v)
		if err != nil {
			return 0, err
		}
		return s.add(json.RawMessage(slots.Replace(string(data))))
	}
	out := plan{Names: p.Names, Ready: []string{}, Steps: []int{}, Result: []int{}, Who: p.Who, Built: p.Built, Why: p.Why}
	out.Ready = append(out.Ready, p.Ready...)
	for _, step := range p.Steps {
		i, err := put(&c.steps, step)
		if err != nil {
			return err
		}
		out.Steps = append(out.Steps, i)
	}
	for _, line := range p.Result {
		i, err := put(&c.lines, line)
		if err != nil {
			return err
		}
		out.Result = append(out.Result, i)
	}
	i, err := put(&c.plans, out)
	if err != nil {
		return err
	}
	// the key of the set names the lost card by its slot
	a.Lost = slots.Replace(named.Lost)
	c.sets[setKey(a)] = i
	return nil
}

// lists is the file: one item on each line, so that a change reads as a change.
func (c *catalogue) lists() ([]byte, error) {
	var b bytes.Buffer
	first, err := encode(about)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(&b, "{\n\"about\": %s", first)
	array := func(name string, s *shared) {
		fmt.Fprintf(&b, ",\n%q: [", name)
		for i, item := range s.items {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
			b.Write(item)
		}
		b.WriteString("\n]")
	}
	object := func(name string, m map[string]int) error {
		fmt.Fprintf(&b, ",\n%q: {", name)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			key, err := encode(k)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "\n%s: %d", key, m[k])
		}
		b.WriteString("\n}")
		return nil
	}
	array("goals", &c.goals)
	array("texts", &c.texts)
	array("groups", &c.groups)
	array("requests", &c.requests)
	array("steps", &c.steps)
	array("lines", &c.lines)
	array("plans", &c.plans)
	if err := object("sets", c.sets); err != nil {
		return nil, err
	}
	array("refusals", &c.refusals)
	if err := object("refused", c.refused); err != nil {
		return nil, err
	}
	b.WriteString("\n}\n")
	return b.Bytes(), nil
}
