package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "renew for a year": what ends soon under a person's published key, or under a certificate root, gets a later
// end. It is one goal for whatever is due; the ceremony of the bundle says what that is.

type renewGoal struct{}

const renewID = "renew"

// The ends of the ID of a main key, after the ID of its owner.
const (
	gpgKeyEnd  = "/main"
	rootKeyEnd = "/root-main"
)

// renewFromMonths is how long before an end the ceremonies renew.
const renewFromMonths = 4

// ID implements [Goal].
func (renewGoal) ID() string { return renewID }

// Listed says which goal of the list this is.
func (renewGoal) Listed() guide.GoalID { return guide.GoalRenew }

// Read implements [Goal].
func (renewGoal) Read(wish window.Message) (Job, error) {
	w, ok := readChange(wish)
	if !ok || w.Goal != wantRenew {
		return nil, nil
	}
	root, software := strings.HasSuffix(w.Key, rootKeyEnd), strings.HasSuffix(w.Key, softwareKeyEnd)
	end := gpgKeyEnd
	switch {
	case root:
		end = rootKeyEnd
	case software:
		end = softwareKeyEnd
	}
	owner, ok := strings.CutSuffix(w.Key, end)
	if !ok || owner == "" {
		return nil, fmt.Errorf("%w: the wish names no main key", window.ErrMessage)
	}
	return &renewJob{owner: owner, root: root, software: software}, nil
}

// Resume implements [Goal].
func (renewGoal) Resume(p Plan) (Job, error) {
	if p.Root && len(p.Roots) == 0 { // a root in AWS KMS has no card
		return &renewJob{root: true}, nil
	}
	if len(p.Roots) != 2 {
		return nil, fmt.Errorf("app: the plan file does not name the cards of its goal")
	}
	return &renewJob{root: p.Root, signer: p.Roots[0]}, nil
}

// renewJob is the goal with what its plan said, which the steps keep saying after the renewal is done.
type renewJob struct {
	owner string
	// root is true for a certificate root, and false for a GPG key.
	root bool
	// software is true for the GPG key of a software project, and standby when its standby's own card signs.
	software, standby bool
	// signer is the card that signs, until the new end of what is renewed first, and touches how often the card is touched.
	signer, until string
	touches       int
	// cloud are the sessions of a root in AWS KMS.
	cloud cloudAccess
}

func (j *renewJob) access() *cloudAccess { return &j.cloud }

func (j *renewJob) find(s sight) (*Facts, error) {
	for _, f := range s.bundles {
		if s.owner(f.Dir) == j.owner && (j.root && f.Company != nil || j.software && f.hasSoftwareKeys() || !j.root && !j.software && f.Published != "") {
			return f, nil
		}
	}
	return nil, window.ErrNotNow
}

// rootSheet is the sheet of the main key of a certificate root, and those of its root cards.
func rootSheet(f *Facts, owner string, at sight) (KeyFacts, map[string]*CardSheet) {
	key := KeyFacts{ID: owner + rootKeyEnd, Kind: "top", Way: wayRoot, Place: placeCards, Title: f.Company.Name,
		Until: dayText(f.Company.First), RenewBy: renewBy(dayText(f.Company.First))}
	sheets := map[string]*CardSheet{}
	if f.Root != nil && f.Root.Cloud {
		return cloudSheet(key, f), sheets
	}
	for _, k := range f.Company.Keys {
		c, ok := f.Cards[k.Card]
		if !ok {
			continue
		}
		key.Names = append(key.Names, k.Card)
		key.Things = append(key.Things, f.thing(k.Card))
		key.Cards = append(key.Cards, KeyCard{ID: at.cardID(c), Name: k.Card})
		sheets[k.Card] = &CardSheet{ID: at.cardID(c), Keys: List[KeyLink]{{ID: key.ID, Text: "Your certificate root"}},
			Lost: &WouldEnd{Keys: 1, Cards: cardsAfterLoss(len(f.Company.Keys)), Root: true}}
	}
	// A root card whose key was taken off the list holds nothing that counts. Only a key that ended as compromised says that it was lost.
	for _, k := range f.Company.Revoked {
		if c, ok := f.Cards[k.Card]; ok && k.Reason == openpgp.Compromised.Text {
			sheets[k.Card] = &CardSheet{ID: at.cardID(c), Gone: &Gone{Why: "lost", Day: ""}}
		}
	}
	return key, sheets
}

// cardsAfterLoss says of a root with so many keys what takes the place of a lost card.
func cardsAfterLoss(keys int) string {
	if keys > 2 {
		return "The other keys stay, and no new card is needed."
	}
	return "A new card takes its place."
}

// renewal is what the bundle says of its renewal now.
type renewal struct {
	// kind is what the next ceremony of the bundle is, and due whether a renewal is due, which another ceremony may go before.
	kind next.Kind
	due  bool
	// plan and signer are set when the next ceremony is the renewal.
	plan   *ceremony.PlanOut
	signer string
}

func (j *renewJob) wanted() next.Kind {
	if j.root {
		return next.CompanyRenewal
	}
	return next.Renewal
}

// look judges the renewal and plans it when it is the next ceremony. It writes nothing.
func (j *renewJob) look(f *Facts) (out renewal, err error) {
	b, err := next.Open(f.Dir)
	if err != nil {
		return out, err
	}
	defer func() { _ = b.Close() }()
	c, err := b.Next(context.Background(), f.now, next.Options{})
	if err != nil {
		return out, err
	}
	out.kind = c.Kind()
	// an entry of a signing key that has no key yet is no step that stands before the renewal
	if e, ok := f.pendingSigning(); ok && e.ARN == "" && j.software && out.kind == next.Subkeys && !c.Found().RenewalDue() {
		out.kind = next.Nothing
	}
	out.due = out.kind == j.wanted() || !j.root && c.Found().RenewalDue()
	if out.kind != j.wanted() {
		return out, nil
	}
	if inCloud(f) { // the plan of a root in AWS KMS asks the service, so it is made after the sign-in
		return out, nil
	}
	if err := c.MakePlan(context.Background(), next.PlanInputs{Env: f.env}); err != nil {
		return out, err
	}
	out.plan = c.Plan()
	needs, err := c.Needs()
	if err != nil {
		return out, err
	}
	if i := slices.IndexFunc(needs.Cards, func(k next.Card) bool { return k.Root }); i >= 0 {
		out.signer = needs.Cards[i].Name
	}
	return out, nil
}

// ends are the new ends that the plan gives, each the first of its sort, and zero for a sort that the plan does not renew.
type ends struct {
	// below are the subkeys, main the main key or the certificate of the root, standby the certification of the standby, list
	// the list of roots, and crl the list of revoked certificates of the key that signs.
	below, main, standby, list, crl time.Time
}

// The rows of the renewal of an intermediate join the items here, and [renewJob.rows] then says them.
func newEnds(p *ceremony.PlanOut) (e ends) {
	first := func(at *time.Time, t time.Time) {
		if at.IsZero() || t.Before(*at) {
			*at = t
		}
	}
	for _, i := range p.Plan.Renewal.Items {
		t, err := time.Parse(time.RFC3339, i.Ends)
		if err != nil {
			continue
		}
		switch {
		case i.Object == files.RenewRootList:
			first(&e.list, t)
		case strings.HasPrefix(i.Object, "roots/"):
			first(&e.main, t)
		case strings.HasPrefix(i.Object, "vouches/"):
			first(&e.standby, t)
		default:
			first(&e.below, t)
		}
	}
	e.crl = newCRLEnd(p)
	return e
}

// newCRLEnd is the next update of the CRL that the key of a company signs in the plan, or zero when it signs none. A CRL
// is made new and is no item of the plan (docs/reference/ceremony-record.md).
func newCRLEnd(p *ceremony.PlanOut) time.Time {
	root := p.Plan.Root
	if root == nil || !slices.ContainsFunc(p.Plan.Renewal.Writes, func(w string) bool { return strings.HasSuffix(w, "/crl-"+root.Label+".pem") }) {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, p.Plan.CeremonyTime)
	if err != nil {
		return time.Time{}
	}
	end, err := pki.AddMonths(at, pki.CRLValidityMonths)
	if err != nil {
		return time.Time{}
	}
	return end
}

// lead says the new end dates, and keeps the first of them.
func (j *renewJob) lead(e ends) string {
	if j.software {
		return j.softwareLead(e)
	}
	switch {
	case j.root:
		j.until = dayText(e.main)
		lead := "After this your root is valid until " + j.until
		if !e.list.IsZero() {
			if e.crl.IsZero() {
				lead += ", and its list of roots until " + dayText(e.list)
			} else {
				lead += ", its list of roots until " + dayText(e.list)
			}
		}
		if !e.crl.IsZero() {
			lead += ", and its list of revoked certificates until " + dayText(e.crl)
		}
		return lead + "."
	case e.below.IsZero(): // the standby's own card extends its key, and nothing else
		j.until = dayText(e.main)
		return "After this your standby key is valid until " + j.until + "."
	}
	j.until = dayText(e.below)
	lead := "After this your day-to-day keys are valid until " + j.until + "."
	if !e.main.IsZero() {
		lead += " Your main key is extended too, until " + dayText(e.main) + "."
	}
	return lead
}

// rows are the parts of the plan.
func (j *renewJob) rows(publishes bool) []ChangeRow {
	if j.software {
		return j.softwareRows()
	}
	back := ChangeRow{Title: "Put " + j.signer + " back", Does: "In its place."}
	what := ChangeRow{Title: "New dates", Does: fmt.Sprintf("ritueel gives every key a new last day. You need %s and its PIN. %s.", j.signer, touchesText(j.touches))}
	if j.root {
		what.Does = fmt.Sprintf("ritueel gives your root a new last day. You need %s and its PIN. %s.", j.signer, touchesText(j.touches))
		return []ChangeRow{what, {Title: "Root certificate", Does: "Take the new files from the folder of your keys: the same key, with a later last day."}, back}
	}
	does := publishRow
	if !publishes {
		does = "Publish the new dates yourself. This cannot be taken back."
	}
	return []ChangeRow{what, {Title: "Publish", Does: does}, back}
}

// Preview implements [Job].
func (j *renewJob) Preview(f *Facts) (any, error) {
	p := ChangesPreview{Who: List[Who]{{Text: "Others fetch your public key again."}}, Guide: &Link{Page: "guide", Slug: gpgGuide, Place: placeCards}}
	switch {
	case j.software:
		p.Who, p.Guide = List[Who]{{Text: "Whoever checks your releases fetches your public key again."}}, nil
		p.NotBuilt = keyringBySelf
	case j.root:
		p.Who, p.Guide = List[Who]{{Text: "Your machines need the new root certificate before the old one ends."}}, nil
	case !f.Publishes:
		p.NotBuilt = notPublished
	}
	p.Lead = "Renew for a year."
	if f.Open != "" {
		return p.cannot(unfinished), nil
	}
	if f.HalfEnded != nil {
		return p.cannot(f.endFirst()), nil
	}
	r, err := j.look(f)
	if err != nil {
		return p.cannot(sentence(err)), nil
	}
	switch {
	case r.plan != nil:
	case inCloud(f) && r.kind == j.wanted():
		return cloudRenewPreview(p, f, j.dueServices(f)), nil
	case r.due || r.kind != next.Nothing:
		return p.cannot("Another step of this folder comes first, and this window does not do it. ritueel apply does it." + j.dueServices(f)), nil
	default:
		why := "ritueel renews from " + dayText(j.renewsFrom(f)) + "."
		if due := j.dueServices(f); due != "" {
			p.Lead = "A certificate of a service is due."
			return p.cannot(strings.TrimSpace(due) + " Your root itself is not due: " + why), nil
		}
		p.Lead = "Nothing is due yet."
		return p.cannot("Nothing is due yet. " + why), nil
	}
	if f.Cards[r.signer].Kind != testCard && !f.realRootCards {
		return p.cannot(realRefused), nil
	}
	j.signer, j.touches = r.signer, int(r.plan.Plan.Touches)
	j.standby = j.software && r.signer == f.Software.Standby
	p.Lead = j.lead(newEnds(r.plan))
	p.Rows = j.rows(f.Publishes)
	p.Ready, p.CanStart = r.signer+" and its PIN.", true
	return p, nil
}

// renewsFrom is the first day on which a renewal is due.
func (j *renewJob) renewsFrom(f *Facts) time.Time {
	if j.root {
		return f.Company.RenewalFrom
	}
	if j.software {
		return softwareFrom(f)
	}
	return f.DayEnd.AddDate(0, -renewFromMonths, 0)
}

// Outline implements [Job].
func (j *renewJob) Outline(f *Facts) Outline {
	if j.root && inCloud(f) {
		return j.cloudOutline()
	}
	j.software = !j.root && f.hasSoftwareKeys()
	if r, err := j.look(f); err == nil && r.plan != nil && (j.signer == "" || j.signer == r.signer) {
		j.signer, j.touches = r.signer, int(r.plan.Plan.Touches)
		j.standby = j.software && r.signer == f.Software.Standby
		j.lead(newEnds(r.plan))
	}
	way, run := wayGPG, RunRenew
	if j.root {
		way, run = wayRoot, RunRenewRoot
	}
	if j.software {
		way = waySoftware
	}
	out := Outline{Title: "Renew for a year", Way: way, Place: placeCards, Parts: []string{"Renew", "Put away"}, Later: true}
	renew := &TouchStep{Base: Base{Kind: "touch", Part: 0, Title: "Renew your keys", Needs: j.signer + " and its PIN"},
		Run: run, Card: j.signer, Cards: []string{j.signer}, Touches: j.touches}
	if j.until != "" {
		renew.About = []string{j.until}
	}
	out.Steps = append(out.Steps, Work{View: renew, Done: j.done, Do: func(ctx context.Context, l *Leader) error {
		f := l.Facts()
		if err := l.s.cfg.Keeper.KeepPlan(Plan{Goal: renewID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), Roots: j.rootCards(f), Root: j.root}); err != nil {
			return err
		}
		name := f.Name
		if j.root {
			name = f.Company.Name
		}
		return l.Ceremony(ctx, Ceremony{Kind: j.wanted(), Card: j.signer, Phase: PhaseRun, Name: name, Step: renew})
	}})
	apart := ""
	if cards := j.rootCards(f); len(cards) == 2 {
		apart = cards[1]
	}
	back := 1
	if j.software { // a software key is not published here: its new keyring file is saved
		out.Parts, back = []string{"Renew", "Keyring file", "Put away"}, 2
		out.Steps = append(out.Steps, keyringWork(1))
	} else if f.Publishes && !j.root { // a certificate root is not published
		out.Parts, back = []string{"Renew", "Publish", "Put away"}, 2
		out.Steps = append(out.Steps, publishWork(PublishStep{Base: publishBase(1, "Publish what changed"), Which: "changed", Main: f.Published}))
	}
	last := cardBack(j.signer, apart, back)
	if j.root {
		do := last.Do
		last.Do = func(ctx context.Context, l *Leader) error {
			if err := do(ctx, l); err != nil {
				return err
			}
			line := installLeft(l.Facts().Company.Name)
			line.Renewed = true
			l.left = append(l.left, line)
			return nil
		}
	}
	out.Steps = append(out.Steps, last)
	return out
}

// rootCards are the two root cards as the plan file keeps them: the card that signs first. A card whose key is ended is still one.
func (j *renewJob) rootCards(f *Facts) []string {
	var others []string
	for name, c := range f.Cards {
		if known, _ := f.Book.card(c.Serial); name != j.signer && known.Role == RoleRoot {
			others = append(others, name)
		}
	}
	slices.Sort(others)
	if len(others) == 0 {
		return []string{j.signer}
	}
	return []string{j.signer, others[0]}
}

// done reports that nothing is left for the card of the goal to renew. A renewal of the standby's own card can be due right after
// that of the published key, and is another goal.
func (j *renewJob) done(f *Facts) bool {
	r, err := j.look(f)
	return err == nil && (!r.due || r.plan != nil && r.signer != j.signer)
}
