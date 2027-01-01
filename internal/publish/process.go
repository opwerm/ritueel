package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"ritueel.id/ritueel/internal/openpgp"
)

// This file lets the app do the work with a server in a process of its own (record 0021, rule 1; record 0011, rule 3). The app
// gives one [task] to the process and reads one answer. Only public keys, names of servers and a name on GitHub are in a task.
// The process calls Look, Send, Ask and LookAtGitHub of this package: nothing is decided a second time.

// Run gives one task to the publish process and returns its answer. The process ends with the context.
type Run func(ctx context.Context, task []byte) ([]byte, error)

// The kinds of a task.
const (
	doLook = "look"
	doSend = "send"
	doAsk  = "ask"
)

// The most bytes of a task and of an answer.
const (
	maxTask   = 8 << 20
	maxAnswer = 32 << 20
)

type taskKey struct {
	Label       string `json:"label"`
	Active      bool   `json:"active"`
	Certificate []byte `json:"certificate"`
	Own         []byte `json:"own"`
}

type task struct {
	Do      string    `json:"do"`
	Keys    []taskKey `json:"keys"`
	Servers []string  `json:"servers"`
	GitHub  string    `json:"github"`
	// Send are the places in Keys of the keys that a send gives to the one server.
	Send []int `json:"send"`
}

type wireSeen struct {
	Key    int                `json:"key"`
	State  State              `json:"state"`
	Here   []Difference       `json:"here"`
	There  []Difference       `json:"there"`
	Hidden []string           `json:"hidden"`
	Copy   *openpgp.ServedKey `json:"copy"`
	Cause  string             `json:"cause"`
}

type wireServer struct {
	Server string     `json:"server"`
	Keys   []wireSeen `json:"keys"`
}

type wireGitHub struct {
	Name   string     `json:"name"`
	State  State      `json:"state"`
	Cause  string     `json:"cause"`
	Keys   []wireSeen `json:"keys"`
	Others int        `json:"others"`
}

type wireOutcome struct {
	Key       int    `json:"key"`
	Taken     bool   `json:"taken"`
	Refused   bool   `json:"refused"`
	Words     string `json:"words"`
	Cause     string `json:"cause"`
	Mailed    bool   `json:"mailed"`
	MailCause string `json:"mail_cause"`
}

type answer struct {
	Servers  []wireServer  `json:"servers"`
	GitHub   *wireGitHub   `json:"github"`
	Outcomes []wireOutcome `json:"outcomes"`
	Probe    Probe         `json:"probe"`
	Cause    string        `json:"cause"`
}

var errTask = errors.New("publish: this is not a task of the app")

// Serve is the publish process: it reads one task, does it with the network, and writes the answer.
func Serve(ctx context.Context, net Network, in io.Reader, out io.Writer) error {
	var t task
	d := json.NewDecoder(io.LimitReader(in, maxTask))
	d.DisallowUnknownFields()
	if err := d.Decode(&t); err != nil {
		return errTask
	}
	keys := make([]*Key, 0, len(t.Keys))
	for _, k := range t.Keys {
		key, err := NewKey(k.Label, k.Active, k.Certificate, k.Own)
		if err != nil {
			return errTask
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 || len(t.Servers) > MaxServers {
		return errTask
	}
	for _, s := range t.Servers {
		if name, err := ServerName(s); err != nil || name != s {
			return errTask
		}
	}
	if t.GitHub != "" {
		if _, err := GitHubName(t.GitHub); err != nil {
			return errTask
		}
	}
	var a answer
	switch {
	case t.Do == doLook:
		for _, s := range Look(ctx, net, t.Servers, keys) {
			a.Servers = append(a.Servers, wireServer{s.Server, wireKeys(keys, s.Keys)})
		}
		if t.GitHub != "" {
			g := LookAtGitHub(ctx, net, t.GitHub, keys)
			a.GitHub = &wireGitHub{Name: g.Name, State: g.State, Cause: causeText(g.Cause), Keys: wireKeys(keys, g.Keys), Others: g.Others}
		}
	case t.Do == doSend && len(t.Servers) == 1 && len(t.Send) > 0:
		order := Order{Server: t.Servers[0]}
		for _, i := range t.Send {
			if i < 0 || i >= len(keys) {
				return errTask
			}
			order.Keys = append(order.Keys, keys[i])
		}
		for _, s := range Send(ctx, net, []Order{order}, keys) {
			for _, o := range s.Outcomes {
				a.Outcomes = append(a.Outcomes, wireOutcome{Key: place(keys, o.Key), Taken: o.Taken, Refused: o.Refused, Words: o.Words,
					Cause: causeText(o.Cause), Mailed: o.Mailed, MailCause: causeText(o.MailCause)})
			}
			a.Servers = append(a.Servers, wireServer{s.Server, wireKeys(keys, s.After.Keys)})
		}
	case t.Do == doAsk && len(t.Servers) == 1:
		probe, cause := Ask(ctx, net, t.Servers[0], ActiveOf(keys))
		a.Probe, a.Cause = probe, causeText(cause)
	default:
		return errTask
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(a)
}

func place(keys []*Key, k *Key) int {
	for i := range keys {
		if keys[i] == k {
			return i
		}
	}
	return -1
}

func causeText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func causeOf(text string) error {
	if text == "" {
		return nil
	}
	return errors.New(text)
}

func wireKeys(keys []*Key, seen []Seen) []wireSeen {
	out := make([]wireSeen, 0, len(seen))
	for _, s := range seen {
		out = append(out, wireSeen{Key: place(keys, s.Key), State: s.State, Here: s.Here, There: s.There, Hidden: s.Hidden, Copy: s.Copy, Cause: causeText(s.Cause)})
	}
	return out
}

var errAnswer = errors.New("publish: the publish process gave no answer that can be used")

func seenOf(keys []*Key, wire []wireSeen) ([]Seen, error) {
	out := make([]Seen, 0, len(wire))
	for _, w := range wire {
		if w.Key < 0 || w.Key >= len(keys) {
			return nil, errAnswer
		}
		out = append(out, Seen{Key: keys[w.Key], State: w.State, Comparison: Comparison{Here: w.Here, There: w.There, Hidden: w.Hidden}, Copy: w.Copy, Cause: causeOf(w.Cause)})
	}
	return out, nil
}

// do gives a task with the keys to the process and reads its answer.
func (run Run) do(ctx context.Context, t task, keys []*Key) (*answer, error) {
	for _, k := range keys {
		t.Keys = append(t.Keys, taskKey{Label: k.Label, Active: k.Active, Certificate: k.certificate, Own: k.own})
	}
	data, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	out, err := run(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("publish: the publish process did not finish: %w", err)
	}
	var a answer
	if len(out) > maxAnswer || json.Unmarshal(out, &a) != nil {
		return nil, errAnswer
	}
	return &a, nil
}

// Look is [Look] and, with a name, [LookAtGitHub] in the publish process.
func (run Run) Look(ctx context.Context, servers []string, github string, keys []*Key) ([]ServerSeen, *GitHubSeen, error) {
	a, err := run.do(ctx, task{Do: doLook, Servers: servers, GitHub: github}, keys)
	if err != nil {
		return nil, nil, err
	}
	if len(a.Servers) != len(servers) || (a.GitHub == nil) != (github == "") {
		return nil, nil, errAnswer
	}
	out := make([]ServerSeen, 0, len(servers))
	for i, s := range a.Servers {
		seen, err := seenOf(keys, s.Keys)
		if err != nil || s.Server != servers[i] {
			return nil, nil, errAnswer
		}
		out = append(out, ServerSeen{Server: s.Server, Keys: seen})
	}
	if a.GitHub == nil {
		return out, nil, nil
	}
	seen, err := seenOf(keys, a.GitHub.Keys)
	if err != nil {
		return nil, nil, err
	}
	return out, &GitHubSeen{Name: github, State: a.GitHub.State, Cause: causeOf(a.GitHub.Cause), Keys: seen, Others: a.GitHub.Others}, nil
}

// Send is [Send] of one order in the publish process. The caller has the yes of the person for it. With an error it is not
// known what the server took.
func (run Run) Send(ctx context.Context, order Order, keys []*Key) (Sent, error) {
	t := task{Do: doSend, Servers: []string{order.Server}}
	for _, k := range order.Keys {
		t.Send = append(t.Send, place(keys, k))
	}
	a, err := run.do(ctx, t, keys)
	if err != nil {
		return Sent{}, err
	}
	if len(a.Servers) != 1 || len(a.Outcomes) != len(order.Keys) {
		return Sent{}, errAnswer
	}
	after, err := seenOf(keys, a.Servers[0].Keys)
	if err != nil {
		return Sent{}, err
	}
	out := Sent{Server: order.Server, After: ServerSeen{Server: order.Server, Keys: after}}
	for i, o := range a.Outcomes {
		out.Outcomes = append(out.Outcomes, Outcome{Key: order.Keys[i], Taken: o.Taken, Refused: o.Refused, Words: o.Words,
			Cause: causeOf(o.Cause), Mailed: o.Mailed, MailCause: causeOf(o.MailCause)})
	}
	return out, nil
}

// Ask is [Ask] in the publish process, about the key of [ActiveOf]. The process gets that key alone: a task does not say which
// key is a standby key.
func (run Run) Ask(ctx context.Context, server string, keys []*Key) (Probe, error) {
	k := ActiveOf(keys)
	if k == nil {
		return "", errors.New("publish: there is no key to ask about")
	}
	a, err := run.do(ctx, task{Do: doAsk, Servers: []string{server}}, []*Key{k})
	if err != nil {
		return "", err
	}
	return a.Probe, nil
}
