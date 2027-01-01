package app

import (
	"context"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/publish"
)

// This file is what the page shows of a public key: the JSON of ui/src/app/engine/publish.ts.

// PublishStep is the step "Publish" of a goal.
type PublishStep struct {
	Base
	ID       string       `json:"id"`
	Which    string       `json:"which"`
	Main     string       `json:"main"`
	Names    List[string] `json:"names"`
	OldSigns bool         `json:"oldSigns,omitempty"`
	// Gone is the day-to-day card whose keys the goal ended, "" for none.
	Gone string `json:"gone,omitempty"`
}

// PublishFacts is everything that the page of one public key shows.
type PublishFacts struct {
	ID          string              `json:"id"`
	Way         string              `json:"way"`
	Owner       string              `json:"owner,omitempty"`
	Fingerprint string              `json:"fingerprint"`
	File        string              `json:"file"`
	Looked      string              `json:"looked"`
	Again       bool                `json:"again,omitempty"`
	Servers     List[PublishServer] `json:"servers"`
	GitHub      PublishGitHub       `json:"github"`
	Older       *PublishOlder       `json:"older,omitempty"`
	Backups     List[string]        `json:"backups"`
	NotAdded    *notAdded           `json:"notAdded,omitempty"`
	Took        *publishTook        `json:"took,omitempty"`
	Sent        *sentTo             `json:"sent,omitempty"`
	Ask         *PublishAsk         `json:"ask,omitempty"`
	// NoYes says why there is no yes now, in place of the words of the page.
	NoYes string `json:"noYes,omitempty"`
	// Practice is true while the person practises: nothing is published then, and NoYes says so.
	Practice bool `json:"practice,omitempty"`
	// NoCopy is true where nothing can be copied: the window has no right to the clipboard.
	NoCopy bool `json:"noCopy,omitempty"`
	// Sending is true while ritueel sends the key: the page takes only saving and copying then.
	Sending bool `json:"sending,omitempty"`
}

// What a place has of the public key: the words of the page.
const (
	hasLooking = "looking"
	hasOK      = "ok"
	hasNone    = "none"
	hasOld     = "old"
	hasMail    = "mail"
	hasSilent  = "silent"
	hasUnread  = "unread"
	hasMore    = "more"
	hasRefused = "refused"
	hasAsk     = "ask"
)

// PublishServer is the row of one key server.
type PublishServer struct {
	Name   string       `json:"name"`
	Which  string       `json:"which"`
	Lines  List[string] `json:"lines"`
	Ticked *bool        `json:"ticked,omitempty"`
	Mails  bool         `json:"mails,omitempty"`
	Read   bool         `json:"read,omitempty"`
	Says   string       `json:"says,omitempty"`
	// Standby says what it has of a standby key, which ritueel does not send: empty when it has none, as it should be.
	Standby []string `json:"standby,omitempty"`
}

// PublishGitHub is what the public list of a user name has.
type PublishGitHub struct {
	Name   string      `json:"name"`
	Unused bool        `json:"unused"`
	GPG    GitHubEntry `json:"gpg"`
}

// GitHubEntry is one row of GitHub.
type GitHubEntry struct {
	Which  string       `json:"which"`
	Lines  List[string] `json:"lines"`
	Remove string       `json:"remove,omitempty"`
	// Standby is as in [PublishServer].
	Standby []string `json:"standby,omitempty"`
}

// PublishOlder is "Look for older copies".
type PublishOlder struct {
	Asks  List[string]  `json:"asks"`
	Found *PublishFound `json:"found,omitempty"`
}

// PublishFound is "Keys we found".
type PublishFound struct {
	Silent List[string]   `json:"silent"`
	Keys   List[FoundKey] `json:"keys"`
}

// FoundKey is one day-to-day key in the copies.
type FoundKey struct {
	Key    string       `json:"key"`
	Name   string       `json:"name"`
	Which  string       `json:"which"`
	Places List[string] `json:"places"`
	Ends   string       `json:"ends,omitempty"`
	Own    bool         `json:"own"`
	Made   *bool        `json:"made,omitempty"`
	Why    string       `json:"why,omitempty"`
}

// PublishAsk is the one yes before a send, as the page names it. The yes itself is on the question page.
type PublishAsk struct {
	Kind    string       `json:"kind"`
	ID      string       `json:"id"`
	Which   string       `json:"which"`
	Names   List[string] `json:"names"`
	Servers List[string] `json:"servers"`
}

type notAdded struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

type publishTook struct {
	Kind string `json:"kind"`
}

// sentTo is what the last send did at each server.
type sentTo struct {
	// To took it and showed it when it was read back, and Refused said no.
	To      List[string] `json:"to"`
	Refused List[string] `json:"refused"`
	// NotShown said that it took it and did not show it, and for Unsure it is not known whether it took it.
	NotShown List[string] `json:"notShown,omitempty"`
	Unsure   List[string] `json:"unsure,omitempty"`
}

func (s *sentTo) clone() *sentTo {
	return &sentTo{To: slices.Clone(s.To), Refused: slices.Clone(s.Refused), NotShown: slices.Clone(s.NotShown), Unsure: slices.Clone(s.Unsure)}
}

// pubPage is what a sitting knows of the page of one key. The lock of the sitting is held for every member.
type pubPage struct {
	publicBundle
	id, dir, owner string
	list           publish.List
	listFault      bool
	// ctx ends what asks a server for the page.
	ctx  context.Context
	step *PublishStep
	// visit counts the visits, so that an answer for an earlier one is dropped.
	visit int
	// what the servers and GitHub showed
	seen    map[string]publish.ServerSeen
	refused map[string]string
	mailed  map[string]bool
	github  string
	listed  *publish.GitHubSeen
	looked  time.Time
	// what the person did
	noGitHub bool
	off      map[string]bool
	backups  []string
	saved    string
	again    bool
	notAdded *notAdded
	sent     *sentTo
	// changed is true when what was to be sent was another thing after the yes.
	changed bool
	// what is under way
	askingAt                                   map[string]bool
	askingGitHub, askingOlder, adding, sending bool
	found                                      *olderFound
	made                                       map[string]bool
	why                                        map[string]publish.Say
}

type olderFound struct {
	silent []string
	keys   []publish.Found
}

// servers are those of the list.
func (p *pubPage) servers() []string {
	if p.listFault || p.refusal != "" {
		return nil
	}
	return p.list.Servers
}

func (p *pubPage) olderServers() []string {
	if p.listFault || p.refusal != "" {
		return nil
	}
	return publish.LookingAt(p.list, publish.ReadOnly())
}

func (p *pubPage) asking() bool { return len(p.askingAt) > 0 || p.adding }

// nameOf is "your key", and with more than one main key the label of the key with it.
func (p *pubPage) nameOf(k *publish.Key) string {
	switch {
	case k.Standby:
		return "your standby key " + k.Label
	case len(p.keys) == 1:
		return "your key"
	}
	return "your key " + k.Label
}

// standby says that a place has a standby key, which the page does not send (record 0008, rule 21). what follows its name, and then
// is what the person can do with it.
func (p *pubPage) standby(s publish.Seen, what, then string) []string {
	first := "Your standby key " + s.Key.Label + " " + what
	if s.State == publish.StateOlder {
		first = "An older copy of " + p.nameOf(s.Key) + " " + what
	}
	out := []string{first}
	if len(s.There) > 0 {
		for _, line := range append(p.names.There(s.There), publish.Meaning(s.There)) {
			out = append(out, p.nameOf(s.Key)+": "+line)
		}
	}
	return append(out, then)
}

// differences are the lines for what the own copy and another one do not share.
func (p *pubPage) differences(s publish.Seen) []string {
	out := append(p.names.Here(s.Here), p.names.There(s.There)...)
	if len(s.There) > 0 {
		out = append(out, publish.Meaning(s.There))
	}
	if len(p.keys) > 1 {
		for i := range out {
			out[i] = p.nameOf(s.Key) + ": " + out[i]
		}
	}
	return out
}

// server is the row of one server.
func (p *pubPage) server(name string) PublishServer {
	row := PublishServer{Name: name, Which: hasLooking}
	seen, ok := p.seen[name]
	if !ok || p.askingAt[name] {
		return row
	}
	sent, absent, older, more, unread, silent := 0, 0, false, false, false, false
	for _, k := range seen.Keys {
		if !k.Key.IsSent() && k.State.Known() {
			if k.State != publish.StateNotThere {
				row.Standby = append(row.Standby, p.standby(k, "is there.", "Others do not need it before it takes over, and this page does not send it.")...)
			}
			continue
		}
		sent++
		switch k.State {
		case publish.StateNotThere:
			absent++
			if len(p.keys) > 1 {
				row.Lines = append(row.Lines, "It has no copy of "+p.nameOf(k.Key)+".")
			}
		case publish.StateOlder:
			older = true
		case publish.StateNoAnswer:
			silent = true
		case publish.StateNotRead:
			unread = true
		}
		more = more || len(k.There) > 0
		row.Lines = append(row.Lines, p.differences(k)...)
	}
	switch {
	case silent:
		row.Which = hasSilent
	case unread:
		row.Which = hasUnread
	case absent > 0 && absent == sent:
		row.Which, row.Lines = hasNone, nil
	case absent > 0 || older:
		row.Which = hasOld
	case more:
		row.Which = hasMore
	case seen.WaitsForMail():
		row.Which, row.Read = hasMail, p.mailed[name]
	default:
		row.Which, row.Read = hasOK, p.sent != nil && slices.Contains(p.sent.To, name)
	}
	if words, refused := p.refused[name]; refused {
		row.Which, row.Says = hasRefused, words
	}
	if len(seen.ToSend()) > 0 && p.never == "" {
		ticked := !p.off[name]
		row.Ticked, row.Mails = &ticked, publish.MailsAddresses(name)
	}
	return row
}

// gitHubEntry is what the public list of the name has.
func (p *pubPage) gitHubEntry() GitHubEntry {
	switch {
	case p.github == "":
		return GitHubEntry{Which: hasAsk}
	case p.askingGitHub || p.listed == nil:
		return GitHubEntry{Which: hasLooking}
	}
	switch p.listed.State {
	case publish.StateNotThere:
		return GitHubEntry{Which: hasNone}
	case publish.StateNoAnswer:
		return GitHubEntry{Which: hasSilent}
	case publish.StateNotRead:
		return GitHubEntry{Which: hasUnread}
	}
	// the list names a key by the last 16 digits of its fingerprint
	id := func(k *publish.Key) string { return strings.ToUpper(k.Fingerprint[len(k.Fingerprint)-16:]) }
	entry := GitHubEntry{Which: hasNone}
	for _, k := range p.listed.Keys {
		switch {
		case !k.Key.IsSent():
			if k.State != publish.StateNotThere {
				entry.Standby = append(entry.Standby, p.standby(k, "is in the list.",
					"Others do not need it before it takes over. To take it off the list, delete the entry with the key ID "+id(k.Key)+" on GitHub.")...)
			}
		case !k.Key.Active || k.State == publish.StateNotThere:
		case k.State == publish.StateOlder:
			entry.Which, entry.Lines, entry.Remove = hasOld, p.differences(k), id(k.Key)
		case k.State == publish.StateHasMore:
			entry.Which, entry.Lines = hasMore, p.differences(k)
		default:
			entry.Which = hasOK
		}
	}
	return entry
}

func (p *pubPage) older() *PublishOlder {
	if !p.adopted {
		return nil
	}
	o := &PublishOlder{Asks: p.olderServers()}
	if p.found == nil {
		return o
	}
	o.Found = &PublishFound{Silent: p.found.silent}
	for _, f := range p.found.keys {
		one := FoundKey{Key: f.Fingerprint, Name: strings.TrimSuffix(p.names.DayKey(f.Fingerprint, f.Can), " "+f.Fingerprint), Which: string(f.Group),
			Places: f.Places, Ends: dayOf(f.Ends), Own: f.Own}
		if made, said := p.made[f.Fingerprint]; said {
			one.Made = &made
		}
		switch p.why[f.Fingerprint] {
		case publish.SayUnused:
			one.Why = "unused"
		case publish.SayLost:
			one.Why = "lost"
		}
		o.Found.Keys = append(o.Found.Keys, one)
	}
	return o
}

// Why there is no yes, when the page has no words for it.
const (
	noNetwork  = "This ritueel was built without the network. It cannot reach a key server."
	noList     = "Your own list of key servers cannot be used. No other list takes its place, and nothing is sent."
	waitAsking = "ritueel asks the key servers. Wait a moment."
	waitSend   = "ritueel sends your public key. Wait a moment."
	notSame    = "What would be sent changed after you read it, so nothing was sent. Look again, and then say yes once more."
)

// facts is what the page shows. several is true when this computer has keys of more than one owner.
func (p *pubPage) facts(network, several bool, now time.Time) PublishFacts {
	f := PublishFacts{ID: p.id, Way: wayGPG, File: fileName(p.owner), Looked: dayText(now), Again: p.again, NotAdded: p.notAdded,
		Backups: p.backups, GitHub: PublishGitHub{Name: p.github, Unused: p.noGitHub, GPG: p.gitHubEntry()}, Older: p.older(), NoCopy: true,
		Practice: p.refusal == refusalPractice, Sending: p.sending}
	if !p.looked.IsZero() {
		f.Looked = dayText(p.looked)
	}
	if several {
		f.Owner = p.owner
	}
	if len(p.keys) > 0 {
		f.Fingerprint = spaced(publish.ActiveOf(p.keys).Fingerprint)
	}
	if p.saved != "" {
		f.File, f.Took = p.saved, &publishTook{Kind: takeFile}
	}
	if p.sent != nil {
		f.Sent = p.sent.clone()
	}
	if network {
		for _, name := range p.servers() {
			f.Servers = append(f.Servers, p.server(name))
		}
	}
	switch {
	case !network:
		f.NoYes = noNetwork
	case p.refusal != "":
		f.NoYes = p.refusal
	case p.listFault:
		f.NoYes = noList
	case p.never != "":
		f.NoYes = p.never
	case p.sending:
		f.NoYes = waitSend
	case p.asking():
		f.NoYes = waitAsking
	default:
		if p.changed {
			f.NoYes = notSame
		}
		ask := &PublishAsk{Kind: askSend, ID: p.id, Which: "all"}
		for _, o := range p.orders() {
			ask.Servers = append(ask.Servers, o.Server)
			if slices.ContainsFunc(p.seen[o.Server].Keys, func(k publish.Seen) bool { return k.Key.IsSent() && len(k.Here) > 0 }) {
				ask.Which = "changed"
			}
		}
		if p.step != nil {
			ask.Which, ask.Names = p.step.Which, p.step.Names
		}
		if len(ask.Servers) > 0 {
			f.Ask = ask
		}
	}
	return f
}

// The reasons of a line of "Left to do" about a public key.
const leftPublish = "publish"

// left is what the page of a key leaves to do, from what the servers showed. ok is false when nothing is known to be left.
func (p *pubPage) left() (l Left, ok bool) {
	if p.never != "" || p.refusal != "" {
		return l, false
	}
	l = Left{Kind: leftPublish, Key: p.id}
	due, held, silent, mail := false, false, "", ""
	for _, name := range p.servers() {
		row := p.server(name)
		due = due || row.Ticked != nil
		switch row.Which {
		case hasOK, hasMail, hasMore, hasOld:
			held = true
		}
		switch {
		case row.Which == hasSilent && silent == "":
			silent = name
		case row.Which == hasMail && mail == "":
			mail = name
		}
	}
	switch {
	case due && !held && silent == "":
		l.Why = "nowhere"
	case due:
		l.Why = "servers"
	case silent != "":
		l.Why, l.Server = "silent", silent
	case mail != "":
		l.Why, l.Server = "mail", mail
	default:
		return l, false
	}
	return l, true
}

// publishFacts are the pages for the view: that of the step of now, or while no goal is there those of every key. The caller
// holds the lock.
func (s *Sitting) publishFacts() (out []PublishFacts) {
	ids := s.order
	if s.goal != nil {
		ids = nil
		if s.stepPage != "" {
			ids = []string{s.stepPage}
		}
	}
	several := len(s.owners) > 1
	for _, id := range ids {
		if p := s.pages[id]; p != nil {
			out = append(out, p.facts(s.cfg.Publish != nil, several, s.cfg.Now()))
		}
	}
	return out
}

// publishLeft are the lines of "Left to do" about public keys. The caller holds the lock.
func (s *Sitting) publishLeft() (out []Left) {
	if s.goal != nil || s.cfg.Publish == nil {
		return nil
	}
	for _, id := range s.order {
		if p := s.pages[id]; p != nil {
			if l, ok := p.left(); ok {
				if len(s.owners) > 1 {
					l.Owner = p.owner
				}
				out = append(out, l)
			}
		}
	}
	return out
}
