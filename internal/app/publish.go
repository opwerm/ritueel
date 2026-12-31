package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/window"
	"ritueel.id/ritueel/internal/window/question"
)

// This file is the Publish page of a public key (record 0021), on its own and as the last part of a goal: what a person presses
// on it, and what ritueel does then. This process talks to no server. It gives the public keys and the names of the servers to
// the publish process ([Config].Publish), which opens no card and no key file, and it sends nothing before the yes on the
// question page. The logic of looking and sending is that of package publish, as the command `ritueel keys publish` has it.
// What the page shows is in publishview.go, and what is read from the disk in publishfiles.go.
//
// Nothing of a visit is kept on the disk, the ticks and the name on GitHub among it. After a restart the page asks the servers
// again, and says what each one has then.

// The acts of the Publish page, and the kind of its yes.
const (
	actPublishOpen      = "publish-open"
	actPublishLook      = "publish-look"
	actPublishTick      = "publish-tick"
	actPublishAdd       = "publish-add"
	actPublishOff       = "publish-off"
	actPublishTake      = "publish-take"
	actPublishOlder     = "publish-older"
	actPublishMade      = "publish-made"
	actPublishSay       = "publish-say"
	actPublishGitHub    = "publish-github"
	actPublishGitHubUse = "publish-github-use"
	actPublishNext      = "publish-next"

	askSend = "send"
)

const (
	// lookGitHub is the place of a "look" that asks GitHub only.
	lookGitHub = "github"
	// takeFile is the one thing that can be taken in the window: it has no right to the clipboard.
	takeFile = "file"
)

// publishWish is what an act of the Publish page holds beside its word.
type publishWish struct {
	id, server, address, name, key, why, kind, place string
	on, made                                         bool
}

// readPublish reads an act of the Publish page.
func readPublish(a act, m window.Message) (act, error) {
	var in struct {
		Do      string  `json:"do"`
		ID      *string `json:"id"`
		At      *string `json:"at"`
		Server  *string `json:"server"`
		On      *bool   `json:"on"`
		Address *string `json:"address"`
		Kind    *string `json:"kind"`
		Key     *string `json:"key"`
		Made    *bool   `json:"made"`
		Why     *string `json:"why"`
		Name    *string `json:"name"`
		Used    *bool   `json:"used"`
	}
	if err := m.Read(&in); err != nil {
		return a, err
	}
	has := map[string]bool{"id": in.ID != nil, "at": in.At != nil, "server": in.Server != nil, "on": in.On != nil, "address": in.Address != nil,
		"kind": in.Kind != nil, "key": in.Key != nil, "made": in.Made != nil, "why": in.Why != nil, "name": in.Name != nil, "used": in.Used != nil}
	need := map[string][]string{
		actPublishOpen: {"id"}, actPublishLook: {"id"}, actPublishTick: {"id", "server", "on"}, actPublishAdd: {"id", "address"},
		actPublishOff: {"id", "server"}, actPublishTake: {"id", "kind"}, actPublishOlder: {"id"}, actPublishMade: {"id", "key", "made"},
		actPublishSay: {"id", "key", "why"}, actPublishGitHub: {"id", "name"}, actPublishGitHubUse: {"id", "used"}, actPublishNext: {},
	}[a.word]
	for member, there := range has {
		optional := member == "at" && a.word == actPublishLook
		if there != slices.Contains(need, member) && !optional {
			return a, fmt.Errorf("%w: the act %s has other members", window.ErrMessage, a.word)
		}
	}
	w := &publishWish{}
	for to, from := range map[*string]*string{&w.id: in.ID, &w.place: in.At, &w.server: in.Server, &w.address: in.Address, &w.kind: in.Kind,
		&w.key: in.Key, &w.why: in.Why, &w.name: in.Name} {
		if from != nil {
			*to = *from
		}
	}
	w.on = in.On != nil && *in.On || in.Used != nil && *in.Used
	w.made = in.Made != nil && *in.Made
	a.pub = w
	return a, nil
}

// publishAct does a press on the Publish page that no step waits for. It returns when the wish is taken: what asks a server
// goes on by itself.
func (s *Sitting) publishAct(a act) error {
	if id, ok := strings.CutPrefix(a.word, asks(askSend)+":"); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		// in a goal the step waits for this yes itself
		p := s.pages[id]
		if p == nil || s.job != nil || p.sending || p.asking() {
			return window.ErrNotNow
		}
		s.work.Go(func() { s.send(s.life, p) })
		return nil
	}
	w := a.pub
	if w == nil || a.word == actPublishNext {
		return window.ErrNotNow
	}
	if a.word == actPublishTake {
		return s.takePublic(w.id, w.kind)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pages[w.id]
	if p == nil || s.job != nil && s.stepPage != w.id || p.sending {
		return window.ErrNotNow
	}
	switch a.word {
	case actPublishOpen:
		if p.step == nil {
			p.fresh()
			s.askServers(p, p.servers(), p.github)
		}
	case actPublishLook:
		switch {
		case w.place == "":
			p.again = true
			s.askServers(p, p.servers(), p.github)
		case w.place == lookGitHub && p.github != "":
			s.askServers(p, nil, p.github)
		case slices.Contains(p.servers(), w.place):
			s.askServers(p, []string{w.place}, "")
		default:
			return window.ErrNotNow
		}
	case actPublishTick:
		p.off[w.server] = !w.on
	case actPublishAdd:
		s.addServer(p, w.address)
	case actPublishOff:
		if err := s.saveList(p, w.server); err != nil {
			return err
		}
	case actPublishOlder:
		s.askOlder(p)
	case actPublishMade:
		return s.sayAbout(p, w.key, func(made map[string]bool, why map[string]publish.Say, f publish.Found) bool {
			if f.Own {
				return false
			}
			made[w.key] = w.made
			if !w.made {
				delete(why, w.key)
			}
			return true
		})
	case actPublishSay:
		say, known := map[string]publish.Say{"": "", "unused": publish.SayUnused, "lost": publish.SayLost}[w.why]
		return s.sayAbout(p, w.key, func(made map[string]bool, why map[string]publish.Say, f publish.Found) bool {
			if !known || !f.Own && !made[w.key] {
				return false
			}
			delete(why, w.key)
			if say != "" {
				why[w.key] = say
			}
			return true
		})
	case actPublishGitHub:
		name := ""
		if w.name != "" {
			var err error
			if name, err = publish.GitHubName(w.name); err != nil {
				return window.ErrNotNow
			}
		}
		p.github, p.listed, p.noGitHub = name, nil, false
		if name != "" {
			s.askServers(p, nil, name)
		}
	case actPublishGitHubUse:
		p.github, p.listed, p.noGitHub = "", nil, !w.on
	default:
		return window.ErrNotNow
	}
	s.told()
	return nil
}

// askServers asks the servers, and GitHub when a name is given. The caller holds the lock.
func (s *Sitting) askServers(p *pubPage, servers []string, github string) {
	if s.cfg.Publish == nil || p.refusal != "" {
		return
	}
	servers = slices.DeleteFunc(slices.Clone(servers), func(name string) bool { return p.askingAt[name] })
	if p.askingGitHub {
		github = ""
	}
	if len(servers) == 0 && github == "" {
		return
	}
	for _, name := range servers {
		p.askingAt[name] = true
	}
	p.askingGitHub = p.askingGitHub || github != ""
	ctx, visit, keys := p.ctx, p.visit, p.keys
	s.work.Go(func() {
		seen, listed, err := s.cfg.Publish.Look(ctx, servers, github, keys)
		if err != nil && ctx.Err() == nil {
			s.cfg.Fault(err)
		}
		s.update(func() {
			if p.visit != visit {
				return
			}
			for i, name := range servers {
				delete(p.askingAt, name)
				switch {
				case ctx.Err() != nil:
				case err != nil:
					p.seen[name] = noAnswer(name, keys)
				default:
					p.seen[name] = seen[i]
					delete(p.refused, name)
				}
			}
			if github != "" {
				p.askingGitHub = false
				if p.github == github && ctx.Err() == nil {
					p.listed = listed
					if err != nil {
						p.listed = &publish.GitHubSeen{Name: github, State: publish.StateNoAnswer}
					}
				}
			}
			p.looked = s.cfg.Now()
		})
	})
}

// noAnswer is what is known of a server when the publish process did not finish: nothing.
func noAnswer(server string, keys []*publish.Key) publish.ServerSeen {
	out := publish.ServerSeen{Server: server}
	for _, k := range keys {
		out.Keys = append(out.Keys, publish.Seen{Key: k, State: publish.StateNoAnswer})
	}
	return out
}

// addServer puts a server on the person's own list after it answered (record 0021, rule 8). The caller holds the lock.
func (s *Sitting) addServer(p *pubPage, address string) {
	p.notAdded = nil
	name, err := publish.ServerName(address)
	refuse := func(name, why string) { p.notAdded = &notAdded{Name: name, Why: why} }
	switch {
	case err != nil:
		refuse(address, "form")
		return
	case slices.Contains(p.list.Servers, name):
		refuse(name, "there")
		return
	case s.cfg.Publish == nil || p.refusal != "" || p.adding:
		return
	}
	p.adding = true
	ctx, visit, keys := p.ctx, p.visit, p.keys
	s.work.Go(func() {
		probe, err := s.cfg.Publish.Ask(ctx, name, keys)
		if err != nil && ctx.Err() == nil && probe == "" {
			s.cfg.Fault(err)
		}
		s.update(func() {
			if p.visit != visit {
				return
			}
			p.adding = false
			switch {
			case ctx.Err() != nil:
			case probe == publish.ProbeShows || probe == publish.ProbeNotThere:
				if s.changeList(p, func(l publish.List) (publish.List, error) { return l.With(name) }) == nil {
					p.off[name] = false
					s.askServers(p, []string{name}, "")
				}
			case probe == publish.ProbeOther:
				refuse(name, "other")
			default:
				refuse(name, "silent")
			}
		})
	})
}

// askOlder looks for older copies of the key, at the servers that the page names (record 0021, rule 9). The caller holds the
// lock.
func (s *Sitting) askOlder(p *pubPage) {
	servers := p.olderServers()
	if s.cfg.Publish == nil || p.refusal != "" || p.askingOlder || len(servers) == 0 && p.github == "" {
		return
	}
	p.askingOlder = true
	ctx, visit, keys, github, names, now := p.ctx, p.visit, p.keys, p.github, p.names, s.cfg.Now()
	s.work.Go(func() {
		seen, listed, err := s.cfg.Publish.Look(ctx, servers, github, keys)
		if err != nil && ctx.Err() == nil {
			s.cfg.Fault(err)
		}
		s.update(func() {
			if p.visit != visit {
				return
			}
			p.askingOlder = false
			if ctx.Err() != nil {
				return
			}
			found := &olderFound{}
			if err != nil {
				found.silent = servers
			}
			for _, one := range seen {
				if !one.Known() {
					found.silent = append(found.silent, one.Server)
				}
			}
			found.keys = publish.Sort(seen, listed, func(fp string) bool { return names.Cards[fp] != "" || fp == names.Encryption }, now)
			p.found = found
		})
	})
}

// choices are the answers of the person about the keys that were found.
func (p *pubPage) choices() (out []publish.Choice) {
	for _, f := range p.found.keys {
		if made, said := p.made[f.Fingerprint]; said {
			say := publish.SayNotMine
			if made {
				say = publish.SayMine
			}
			out = append(out, publish.Choice{Fingerprint: f.Fingerprint, Say: say})
		}
		if say := p.why[f.Fingerprint]; say != "" {
			out = append(out, publish.Choice{Fingerprint: f.Fingerprint, Say: say})
		}
	}
	return out
}

// sayAbout takes one answer about a key that was found. change says whether it can be said at all, and the answers together
// must make a plan.
//
// The ceremony that ends and adds keys joins here: publish.Decide(p.found.keys, p.choices()) is the one plan of record 0021,
// rule 11. It is not built, so the plan is only shown.
func (s *Sitting) sayAbout(p *pubPage, key string, change func(made map[string]bool, why map[string]publish.Say, f publish.Found) bool) error {
	if p.found == nil {
		return window.ErrNotNow
	}
	i := slices.IndexFunc(p.found.keys, func(f publish.Found) bool { return f.Fingerprint == key })
	if i < 0 {
		return window.ErrNotNow
	}
	made, why := map[string]bool{}, map[string]publish.Say{}
	for k, v := range p.made {
		made[k] = v
	}
	for k, v := range p.why {
		why[k] = v
	}
	before, beforeWhy := p.made, p.why
	if !change(made, why, p.found.keys[i]) {
		return window.ErrNotNow
	}
	p.made, p.why = made, why
	if _, err := publish.Decide(p.found.keys, p.choices()); err != nil {
		p.made, p.why = before, beforeWhy
		return window.ErrNotNow
	}
	s.told()
	return nil
}

/* ---- the yes and the send ---- */

// orders are what the one yes is about: each server with a tick, with the keys that a send brings something of. The caller
// holds the lock.
func (p *pubPage) orders() (out []publish.Order) {
	if p.never != "" || p.refusal != "" {
		return nil
	}
	for _, name := range p.servers() {
		if keys := p.seen[name].ToSend(); len(keys) > 0 && !p.off[name] && !p.askingAt[name] {
			out = append(out, publish.Order{Server: name, Keys: keys})
		}
	}
	return out
}

// sameOrders reports whether two lists of orders send the same bytes to the same servers.
func sameOrders(a, b []publish.Order) bool {
	return slices.EqualFunc(a, b, func(x, y publish.Order) bool {
		return x.Server == y.Server && slices.EqualFunc(x.Keys, y.Keys, func(k, l *publish.Key) bool { return slices.Equal(k.Armour, l.Armour) })
	})
}

const publishTitle = "Publish your public key?"

// send asks for the one yes on the question page, and sends what it names, one server after the other (record 0021, rules 3
// and 4). It reports whether a server took something. It ends with ctx: what was not sent by then is not sent.
func (s *Sitting) send(ctx context.Context, p *pubPage) (took bool) {
	s.mu.Lock()
	orders := p.orders()
	if s.practising || p.sending || p.asking() || len(orders) == 0 || s.cfg.Publish == nil {
		s.mu.Unlock()
		return false
	}
	p.sending, p.changed = true, false
	keys, several := p.keys, len(p.keys) > 1
	s.told()
	s.mu.Unlock()
	defer s.update(func() { p.sending = false })

	var servers []string
	for _, o := range orders {
		servers = append(servers, o.Server)
	}
	lines := []string{"ritueel sends your public key to " + strings.Join(servers, " and ") + ".", "This will be sent:"}
	for _, l := range publish.Offer(orders, func(k *publish.Key) string {
		if several {
			return "your key " + k.Label
		}
		return "your key"
	}) {
		lines = append(lines, strings.TrimSpace(l))
	}
	err := s.cfg.Window.Begin(ctx, question.Step{Title: publishTitle, Lines: lines, Button: "Publish"})
	if yes, err := said(ctx, err); !yes {
		if err != nil && ctx.Err() == nil && !errors.Is(err, question.ErrNo) {
			s.cfg.Fault(err)
		}
		return false
	}
	// the key and the list are read again: the yes is for what was shown
	again, err := s.readPublic(ctx, p.dir)
	list, listErr := publish.LoadList(s.cfg.Lists)
	s.mu.Lock()
	now := p.orders()
	changed := err != nil || listErr != nil || again.never != p.never || again.refusal != p.refusal ||
		!slices.EqualFunc(again.keys, keys, func(k, l *publish.Key) bool { return slices.Equal(k.Armour, l.Armour) }) ||
		slices.ContainsFunc(now, func(o publish.Order) bool { return !slices.Contains(list.Servers, o.Server) }) || !sameOrders(now, orders)
	p.changed = changed
	s.mu.Unlock()
	if changed {
		return false
	}
	sent := &sentTo{}
	for _, o := range orders {
		if ctx.Err() != nil {
			break
		}
		res, err := s.cfg.Publish.Send(ctx, o, keys)
		if err != nil {
			if ctx.Err() == nil {
				s.cfg.Fault(err)
			}
			sent.Unsure = append(sent.Unsure, o.Server)
			s.update(func() {
				p.seen[o.Server], p.sent = noAnswer(o.Server, keys), sent.clone()
				p.off[o.Server] = true
			})
			continue
		}
		s.update(func() {
			took = p.took(o.Server, res, sent) || took
			p.sent = sent.clone()
		})
	}
	return took
}

// took takes what one server did with what it got. The caller holds the lock.
func (p *pubPage) took(server string, res publish.Sent, sent *sentTo) bool {
	p.seen[server] = res.After
	all, refused, words, mailed := true, false, "", false
	for _, o := range res.Outcomes {
		all = all && o.Taken
		mailed = mailed || o.Mailed
		if o.Refused {
			refused, words = true, o.Words
		}
	}
	switch {
	case refused:
		sent.Refused = append(sent.Refused, server)
		p.refused[server] = words
		p.off[server] = true // what a server refused has no tick any more
	case !all:
		sent.Unsure = append(sent.Unsure, server)
	case !res.Good():
		sent.NotShown = append(sent.NotShown, server)
	default:
		sent.To = append(sent.To, server)
		p.mailed[server] = mailed
	}
	return all
}

/* ---- the step of a goal ---- */

// publishRow is the row "Publish" of the plan of a change.
const publishRow = "Publish your public key again. This cannot be taken back."

// publishBase is the head of a step "Publish".
func publishBase(part int, title string) Base {
	return Base{Kind: "publish", Part: part, Title: title, Needs: "your yes. This cannot be taken back"}
}

// publishWork is the step "Publish" of a goal. No file says that it was done, so a goal that goes on shows it again.
func publishWork(step PublishStep) Work {
	return Work{View: &step, Do: func(ctx context.Context, l *Leader) error { return l.Publish(ctx, step) }}
}

// published reports that a server shows the public key as it is now, so that a step that is shown again, after a stop, says
// that it was sent and not that it is still to be sent.
func (p *pubPage) published() bool {
	if p.sending || p.asking() {
		return false
	}
	return slices.ContainsFunc(p.servers(), func(name string) bool {
		which := p.server(name).Which
		return which == hasOK || which == hasMail || which == hasMore
	})
}

// Publish is the last part of a goal that made a GPG key: the Publish page, until the person goes on. A stop ends what is
// under way, and the step asks the servers again when the goal goes on.
func (l *Leader) Publish(ctx context.Context, step PublishStep) error {
	s := l.s
	id, owner, dir := "", "", s.dir
	for _, o := range l.Facts().Book.Owners {
		if slices.Contains(o.Bundles, dir) {
			id, owner = o.ID+"/"+mainTile, o.Name
		}
	}
	if id == "" {
		return errors.New("app: the bundle of the goal is in no list")
	}
	p, err := s.pageOf(ctx, id, dir)
	if err != nil {
		return err
	}
	step.ID = id
	l.Change(&step)
	var backups []string
	for _, spot := range l.places {
		backups = append(backups, spot.Name)
	}
	s.update(func() {
		sent := p.sent
		p.owner = owner
		p.fresh()
		p.sent, p.ctx, p.step, p.backups, s.stepPage = sent, ctx, &step, backups, id
		s.askServers(p, p.servers(), p.github)
	})
	defer s.update(func() {
		p.ctx, p.step, s.stepPage = s.life, nil, ""
	})
	now := Now{Phase: PhaseForm}
	for {
		a, err := l.Form(ctx, now, actPublishNext, asks(askSend)+":"+id)
		if err != nil {
			return err
		}
		if a.word == actPublishNext {
			return nil
		}
		if s.send(ctx, p) {
			now.Phase = PhaseDone // the page stays, so that the person takes the public key
		}
	}
}

// fresh forgets what a visit of the page brought. The list, the name on GitHub and what the servers showed stay.
func (p *pubPage) fresh() {
	p.visit++
	p.off, p.notAdded, p.saved, p.sent, p.again, p.changed = map[string]bool{}, nil, "", nil, false, false
	p.found, p.made, p.why = nil, map[string]bool{}, map[string]publish.Say{}
	p.askingAt, p.askingGitHub, p.askingOlder, p.adding = map[string]bool{}, false, false, false
}

// dayOf is the end of a key as the page shows it, "" for none.
func dayOf(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return dayText(t)
}
