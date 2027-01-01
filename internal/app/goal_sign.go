package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
	"ritueel.id/ritueel/internal/window"
)

// This file is the goal "sign an intermediate": the certificate root on two cards signs the request of a service, once for each key of
// a service (record 0024). The request is judged by the ceremony that signs, and nothing of it is written into the bundle before
// the person compared its key with what the service shows. This goal does not renew an intermediate: `ritueel apply` does.

type signGoal struct{}

const (
	signID = "sign-intermediate"

	// renewalElsewhere is what a person reads about a service that has a certificate already. It is the one place to change when this
	// goal renews.
	renewalElsewhere = "This service has a certificate already, and this step does not renew it. Put a new request for the same key into a new folder under requests/ of your root, and run ritueel apply."
	signTestOnly     = "This version signs with test keys on test cards only."
	signGuide        = "sign-an-intermediate"

	// signTouches are the touches that the plan of a certificate root counts for one intermediate. A test holds them to the plan.
	signTouches = 4

	// signDefault is the program whose lines the plan shows before the person said which one they have.
	signDefault = guide.RequestSluis
)

// The kinds of the steps of this goal, and the run of its touches.
const (
	StepSignProgram = "sign-program"
	StepSignGet     = "sign-get"
	StepSignOpen    = "sign-open"
	StepSignLimits  = "sign-limits"
	StepSignCompare = "sign-compare"
	StepSignAnswer  = "sign-answer"
	StepSignInstall = "sign-install"
	StepCardBack    = "card-back"

	RunSignRequest = "sign-request"
)

// Why a request is refused before the ceremony, as the page knows the words (ui/src/app/engine/sign.ts).
const (
	refusedKeyType      = "key-type"
	refusedDamaged      = "damaged"
	refusedNoProof      = "no-proof"
	refusedOtherProgram = "other-program"
)

// digitRow is what the name of a service may not hold: it could be the serial number of a card.
var digitRow = regexp.MustCompile(`[0-9]{6}`)

// mayKeepName says whether the plan file may keep the name of the service of this request. A name with a [digitRow] is kept only when sluis
// made it: it ends in the first digits of the SHA-256 of this very request, and what stands before them has no such row.
func mayKeepName(program guide.RequestID, r *request) bool {
	if !digitRow.MatchString(r.stem) {
		return true
	}
	before, digits, ok := guide.CutSluisName(r.stem)
	if program != guide.RequestSluis || !ok || digitRow.MatchString(before) {
		return false
	}
	block, _ := pem.Decode(r.csr)
	if block == nil {
		return false
	}
	sum := sha256.Sum256(block.Bytes)
	return strings.HasPrefix(hex.EncodeToString(sum[:]), digits)
}

// answerPause is how long the page shows that the answer is saved before the next step.
var answerPause = 1500 * time.Millisecond

// errEnded ends a goal that signed nothing, after the person said so or read why.
var errEnded = errors.New("app: the goal ends without a signature")

// SignPlan is the plan of the goal before the start (ui/src/app/engine/changes.ts, "ChangesPreview").
type SignPlan struct {
	Lead     string        `json:"lead"`
	NotBuilt string        `json:"notBuilt,omitempty"`
	Rows     List[SignRow] `json:"rows"`
	Ready    string        `json:"ready"`
	Who      List[SignWho] `json:"who"`
	Guide    *Link         `json:"guide,omitempty"`
	CanStart bool          `json:"canStart"`
	Why      string        `json:"why,omitempty"`
}

func (p SignPlan) canStart() bool { return p.CanStart }

// SignRow is one row of the plan.
type SignRow struct {
	Title string `json:"title"`
	Does  string `json:"does"`
}

// SignWho says who is needed.
type SignWho struct {
	Text string `json:"text"`
}

// SignNow is the state of a step of this goal (ui/src/app/engine/sign.ts).
type SignNow struct {
	Programs    []SignProgram `json:"programs,omitempty"`
	Program     *SignProgram  `json:"program,omitempty"`
	Service     string        `json:"service,omitempty"`
	Steps       *SignSteps    `json:"steps,omitempty"`
	Request     *SignRequest  `json:"request,omitempty"`
	Limits      *SignLimits   `json:"limits,omitempty"`
	Opened      int           `json:"opened,omitempty"`
	Refused     *SignRefused  `json:"refused,omitempty"`
	Until       string        `json:"until,omitempty"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	KeyID       string        `json:"keyId,omitempty"`
	Differs     bool          `json:"differs,omitempty"`
	Answer      *SignAnswer   `json:"answer,omitempty"`
}

// SignProgram is a program that holds the key of an intermediate, as the list has it.
type SignProgram struct {
	ID       guide.RequestID `json:"id"`
	Title    string          `json:"title"`
	Summary  string          `json:"summary"`
	Plain    bool            `json:"plain"`
	Note     string          `json:"note,omitempty"`
	NotTried bool            `json:"notTried"`
	// Tried is the version and the day of a run with the real program, when the list has it.
	Tried string `json:"tried,omitempty"`
	Have  string `json:"have"`
}

// SignSteps are the steps in the other program.
type SignSteps struct {
	List  []SignHow `json:"list"`
	Saved string    `json:"saved,omitempty"`
}

// SignHow is one step in the other program, with the command that it needs.
type SignHow struct {
	Text    string `json:"text"`
	Command string `json:"command,omitempty"`
}

// SignRequest is the request that the person chose.
type SignRequest struct {
	Service string     `json:"service"`
	Files   []string   `json:"files"`
	Names   string     `json:"names,omitempty"`
	Lives   *SignLives `json:"lives,omitempty"`
	Subject string     `json:"subject,omitempty"`
	KeyType string     `json:"keyType,omitempty"`
}

// SignLives is where the proof says that the key of a service lives.
type SignLives struct {
	Place  string `json:"place"`
	Shared bool   `json:"shared"`
}

// SignLimits are the limits of a plain request, as the person set them.
type SignLimits struct {
	Names []string `json:"names"`
	// Ranges are the ranges of IP addresses. With none it signs for no IP address.
	Ranges []string `json:"ranges,omitempty"`
	Which  string   `json:"which"`
}

// SignRefused says why a chosen request is not taken.
type SignRefused struct {
	Why string `json:"why"`
}

// SignAnswer is the answer for the service and the folder for it.
type SignAnswer struct {
	Files   []string `json:"files"`
	SavedIn string   `json:"savedIn"`
}

// ID implements [Goal].
func (signGoal) ID() string { return signID }

// Listed says which goal of the list this is.
func (signGoal) Listed() guide.GoalID { return guide.GoalSignIntermediate }

// signWish is the wish of the page for this goal (ChangesWant "sign").
type signWish struct {
	Goal    string `json:"goal"`
	Key     string `json:"key"`
	Service string `json:"service,omitempty"`
}

// Read implements [Goal].
func (signGoal) Read(wish window.Message) (Job, error) {
	if goal, err := wish.Word("goal"); err != nil || goal != "sign" {
		return nil, nil
	}
	var w signWish
	if err := wish.Read(&w); err != nil {
		return nil, err
	}
	owner, key, ok := strings.Cut(w.Key, "/")
	if !ok || key != "root-main" {
		return nil, window.ErrNotNow
	}
	return &signJob{owner: owner, service: w.Service}, nil
}

// Resume implements [Goal].
func (signGoal) Resume(p Plan) (Job, error) {
	if len(p.Roots) != 2 && len(p.Roots) != 0 || p.Request == "" { // a root in AWS KMS has no card
		return nil, fmt.Errorf("app: the plan file does not name the cards and the program of its goal")
	}
	return &signJob{dir: p.Dir, cards: p.Roots, program: p.Request, got: true, stem: p.Service}, nil
}

// signJob is the goal with the answers of the person.
type signJob struct {
	// owner and service are the wish. dir is the bundle of the root, and cards its two root cards, the one that signs first.
	owner, service string
	dir            string
	cards          []string

	program guide.RequestID
	// got is true when the person has the files of the request.
	got bool
	// stem is the name of the service, once its request is taken.
	stem string
	// wrote are the folder and files that this goal put into the bundle, which alone it may take out again.
	wrote   []string
	chosen  *request
	req     *request
	opened  int
	refused string
	limits  *SignLimits
	// compared is true when the person said that the service shows the same key, and differs when it does not.
	compared, differs bool
	saved, installed  bool
	steps             map[string]string
	// cloud are the sessions of a root in AWS KMS.
	cloud cloudAccess
}

func (j *signJob) access() *cloudAccess { return &j.cloud }

// request is a request that was chosen.
type request struct {
	stem, subject, keyType string
	csr, proof             []byte
	names, uris, ips       []string
	key, keyID             string
	store                  string
}

func (r *request) plain() bool { return r.proof == nil }

// bundleDir is the bundle that the goal works in.
func (j *signJob) bundleDir() string { return j.dir }

// rootOf is the bundle of the certificate root of an owner.
func rootOf(book Book, owner string) *Facts {
	for _, o := range book.Owners {
		if o.ID != owner {
			continue
		}
		for _, dir := range o.Bundles {
			// a bundle that cannot be read is not this root: what is wrong with it is said by "Your keys"
			if f, err := readFacts(context.Background(), book, dir); err == nil && f.Root != nil && (f.Root.Made || f.Root.Cloud) {

				return f
			}
		}
	}
	return nil
}

// Preview implements [Job].
func (j *signJob) Preview(f *Facts) (any, error) {
	p := SignPlan{
		Lead:  "After this a service of yours can make its own certificates. Your root signs a request of the service. ritueel never makes the key of a service.",
		Rows:  List[SignRow]{},
		Who:   List[SignWho]{},
		Guide: &Link{Page: "guide", Slug: signGuide, Place: placeCards},
	}
	root := rootOf(f.Book, j.owner)
	switch {
	case root == nil:
		p.Why = "This root is not here."
		return p, nil
	case j.service != "":
		p.Why = renewalElsewhere
		return p, nil
	case root.HalfEnded != nil:
		p.Why = root.endFirst()
		return p, nil
	case root.Root.Cloud:
		j.dir, j.cards = root.Dir, nil
		return cloudSignPlan(p, root, f.realRootCards), nil
	}
	j.dir, j.cards = root.Dir, slices.Clone(root.Root.Cards)

	if len(j.cards) != 2 {
		p.Why = "This window signs with a root on two cards only."
		return p, nil
	}
	plan, err := guide.PlanOf(guide.Answers{Goal: guide.GoalSignIntermediate, Key: guide.KeyRoot, Place: guide.PlaceCards, Request: signDefault,
		Names: guide.Names{Root: j.cards}})
	if err != nil {
		return nil, err
	}
	// one of the two root cards is enough
	ready := slices.DeleteFunc(slices.Clone(plan.Ready), func(l string) bool { return strings.HasPrefix(l, j.cards[1]) })
	signer := j.cards[0]
	p.Rows = List[SignRow]{
		{Title: "Request", Does: "Say which program holds the intermediate: sluis, OpenBao or cert-manager. ritueel shows how to get the request file from it."},
		{Title: "Check", Does: "Open the request. For a plain request you set the limits. Then compare the fingerprint with the one that the service shows."},
		{Title: "Sign", Does: fmt.Sprintf("Your root signs. You need %s or %s and its PIN. %d touches.", signer, j.cards[1], signTouches)},
		{Title: "Answer", Does: "Save the answer. ritueel shows how to install it in the program."},
		{Title: "Put the card back", Does: "In its place."},
	}
	p.Ready = readyText(ready)
	p.Who = List[SignWho]{{Text: plan.Who}}
	p.CanStart = true
	return p, nil
}

// readyText is the line "Have ready": the things are joined with semicolons, and a whole sentence stands on its own after them.
func readyText(lines []string) string {
	var things, sentences []string
	for _, l := range lines {
		if strings.HasSuffix(l, ".") {
			sentences = append(sentences, l)
		} else {
			things = append(things, l)
		}
	}
	if len(things) > 0 {
		sentences = append([]string{strings.Join(things, "; ") + "."}, sentences...)
	}
	return strings.Join(sentences, " ")
}

/* ---- the programs, from the lists ---- */

// programOf is a program as the list has it. A member that the list may have and this file does not name is taken by its name.
func programOf(r guide.Request) SignProgram {
	p := SignProgram{ID: r.ID, Title: r.Title, Summary: r.Summary, Plain: r.Limits, Note: r.Note, NotTried: r.Mark != "", Have: r.Have}
	var more struct {
		Tried string `json:"tried"`
	}
	if data, err := json.Marshal(r); err == nil && json.Unmarshal(data, &more) == nil {
		p.Tried = more.Tried
	}
	return p
}

func requestOf(id guide.RequestID) guide.Request {
	all := guide.Requests()
	if i := slices.IndexFunc(all, func(r guide.Request) bool { return r.ID == id }); i >= 0 {
		return all[i]
	}
	return guide.Request{ID: id}
}

// howTo is one step for each sentence. A sentence with [guide.ThisCommand] takes the next command of the list.
func howTo(in guide.Instruction, stem string) []SignHow {
	var out []SignHow
	next := 0
	for words := range strings.SplitAfterSeq(in.Text, ". ") {
		h := SignHow{Text: strings.TrimSpace(words)}
		if strings.Contains(h.Text, guide.ThisCommand) && next < len(in.Type) {
			h.Command = in.Type[next]
			if stem != "" {
				h.Command = strings.ReplaceAll(h.Command, "answer.cert.pem", stem+".cert.pem")
			}
			next++
		}
		if h.Text != "" {
			out = append(out, h)
		}
	}
	return out
}

/* ---- the steps ---- */

// Outline implements [Job].
func (j *signJob) Outline(f *Facts) Outline {
	if j.req == nil && j.stem != "" {
		// the goal goes on: the request is in the bundle, and it was taken and compared before it was written
		if r, limits, err := readKept(j.dir, j.stem); err == nil {
			j.req, j.limits, j.compared = r, limits, true
		}
	}
	title := programOf(requestOf(j.program)).Title
	from, many := "", "file"
	if j.program != "" {
		from = " from " + title
		if !requestOf(j.program).Limits {
			many = "files"
		}
	}
	service := "the service"
	if j.req != nil {
		service = j.req.stem
	}
	out := Outline{Title: "Sign an intermediate", Way: wayRoot, Place: placeCards, Parts: []string{"Request", "Check", "Sign", "Answer", "Put the card back"}}
	add := func(kind string, part int, title, needs string, done func() bool, do func(context.Context, *Leader) error) {
		var is func(*Facts) bool
		if done != nil {
			is = func(*Facts) bool { return done() }
		}
		out.Steps = append(out.Steps, Work{View: plain(kind, part, title, needs), Done: is, Do: do})
	}
	add(StepSignProgram, 0, "Say which program holds the intermediate", "nothing", func() bool { return j.program != "" }, j.sayProgram)
	add(StepSignGet, 0, fmt.Sprintf("Get the request %s%s", many, from), "the machine of the service", func() bool { return j.got }, j.get)
	add(StepSignOpen, 1, "Open the request", fmt.Sprintf("the request %s%s", many, from), func() bool { return j.req != nil }, j.open)
	if requestOf(j.program).Limits {
		add(StepSignLimits, 1, "Set the limits", "the names that the service may sign for", func() bool { return j.limits != nil || j.compared }, j.setLimits)
	}
	add(StepSignCompare, 1, "Compare the fingerprint", "the fingerprint that the service shows", func() bool { return j.compared }, j.compare)

	signed := func(f *Facts) bool { return f.Open == "" && j.answered() }
	if inCloud(f) {
		j.cloudSteps(&out, service, signed)
	} else {
		touch := &TouchStep{Base: Base{Kind: "touch", Part: 2, Title: "Sign the certificate of " + service,
			Needs: fmt.Sprintf("one root card and its PIN, %d touches", signTouches)},
			Run: RunSignRequest, Cards: j.cards, Touches: signTouches, About: []string{service}, Sure: j.covers()}
		out.Steps = append(out.Steps, Work{View: touch, Done: signed,
			Do: func(ctx context.Context, l *Leader) error { return j.sign(ctx, l, touch) }})
	}

	add(StepSignAnswer, 3, "Save the answer", "a place for the answer", func() bool { return j.saved }, j.save)
	install := "Install the answer"
	if j.program != "" {
		install += " in " + title
	}
	add(StepSignInstall, 3, install, "the machine of the service", func() bool { return j.installed }, j.install)
	if inCloud(f) { // no card goes back to its place
		out.Parts, out.Place = out.Parts[:len(out.Parts)-1], placeCloud
		return out
	}
	back := &CardBackStep{Base: Base{Kind: StepCardBack, Part: 4, Title: "Put the root card back in its place", Needs: "its place"}}
	if len(j.cards) == 2 {
		back.Card, back.ApartFrom = j.cards[0], j.cards[1]
	}
	out.Steps = append(out.Steps, Work{View: back, Do: func(ctx context.Context, l *Leader) error { return j.putBack(ctx, l, back) }})
	return out
}

// covers is what the typed yes covers, one sentence each.
func (j *signJob) covers() []string {
	r := j.req
	if r == nil {
		return nil
	}
	var sure []string
	if r.plain() {
		if j.limits != nil {
			which := map[string]string{"servers": "servers", "clients": "clients", "both": "servers and clients"}[j.limits.Which]
			all := slices.Clone(j.limits.Names)
			for _, a := range j.limits.Ranges {
				all = append(all, "the addresses "+a)
			}
			sure = append(sure, fmt.Sprintf("The certificate allows %s to sign for %s, for %s.", r.stem, strings.Join(all, ", "), which))
		}
	} else {
		all := slices.Concat(r.names, r.uris, r.ips)
		sure = append(sure, fmt.Sprintf("The certificate allows %s to sign for names that end in %s.", r.stem, strings.Join(all, ", ")))
	}
	more := "No further intermediate below it. Valid for 13 months."
	switch {
	case j.limits != nil && len(j.limits.Ranges) > 0:
		more += " No other IP address."
	case len(r.ips) == 0:
		more += " No IP addresses."
	}
	sure = append(sure, more)
	if r.plain() {
		sure = append(sure, guide.Plain+" A plain request carries no proof.")
	}
	return append(sure, "Your root renews itself in the same step.")
}

func isRange(s string) bool {
	_, err := netip.ParsePrefix(s)
	return err == nil
}

// show is the state of a step with what the job knows so far.
func (j *signJob) show(l *Leader, edit func(*SignNow)) Now {
	n := &SignNow{Opened: j.opened, Until: dayText(l.s.cfg.Now().AddDate(0, pki.IntermediateValidityMonths, 0))}
	if j.program != "" {
		p := programOf(requestOf(j.program))
		n.Program = &p
	}
	if j.req != nil {
		n.Service, n.Fingerprint, n.KeyID = j.req.stem, j.req.key, j.req.keyID
	}
	n.Limits, n.Differs = j.limits, j.differs
	edit(n)
	return Now{Phase: PhaseForm, Root: &RootNow{Sign: n}}
}

func (j *signJob) sayProgram(ctx context.Context, l *Leader) error {
	a, err := l.Form(ctx, j.show(l, func(n *SignNow) {
		for _, r := range guide.Requests() {
			n.Programs = append(n.Programs, programOf(r))
		}
	}), actSignProgram)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(guide.Requests(), func(r guide.Request) bool { return r.ID == a.id }) {
		return window.ErrNotNow
	}
	j.program = a.id
	return errOtherSteps
}

// otherProgram forgets the program and what came with it.
func (j *signJob) otherProgram() error {
	j.program, j.got, j.chosen, j.refused, j.steps = "", false, nil, "", nil
	return errOtherSteps
}

func (j *signJob) get(ctx context.Context, l *Leader) error {
	for {
		a, err := l.Form(ctx, j.withSteps(l, StepSignGet, requestOf(j.program).Get, ""), actSignHaveFiles, actSignSaveSteps, actSignOtherProgram)
		if err != nil {
			return err
		}
		switch a.word {
		case actSignHaveFiles:
			j.got = true
			return nil
		case actSignOtherProgram:
			return j.otherProgram()
		}
		if err := j.saveSteps(ctx, l, StepSignGet, "sign", requestOf(j.program).Get, ""); err != nil {
			return err
		}
	}
}

func (j *signJob) withSteps(l *Leader, kind string, in guide.Instruction, stem string) Now {
	return j.show(l, func(n *SignNow) { n.Steps = &SignSteps{List: howTo(in, stem), Saved: j.steps[kind]} })
}

// folder is where a file goes when the person chose no other place.
func (j *signJob) folder(l *Leader) (Spot, error) {
	if len(l.places) > 0 {
		return l.places[0], nil
	}
	folders, err := l.s.cfg.Places.Folders()
	if err != nil || len(folders) == 0 {
		return Spot{}, errPlace
	}
	return folders[0], nil
}

// saveSteps writes the steps in the other program into a file, to take them to that machine.
func (j *signJob) saveSteps(ctx context.Context, l *Leader, kind, what string, in guide.Instruction, stem string) error {
	at, err := j.folder(l)
	if err != nil {
		return err
	}
	name := what + "-an-intermediate-" + string(j.program) + ".txt"
	var text strings.Builder
	for i, h := range howTo(in, stem) {
		fmt.Fprintf(&text, "%d. %s\n", i+1, h.Text)
		if h.Command != "" {
			fmt.Fprintf(&text, "   %s\n", h.Command)
		}
	}
	if err := copyFile(filepath.Join(at.Path, name), []byte(text.String())); err != nil {
		return l.Say(ctx, "The file is not saved", "ritueel could not write "+name+" there. A file with that name and other words may be there already.")
	}
	if j.steps == nil {
		j.steps = map[string]string{}
	}
	j.steps[kind] = name
	return nil
}

// open lets the person choose the request, and says what ritueel does not take.
func (j *signJob) open(ctx context.Context, l *Leader) error {
	for {
		now := j.show(l, func(n *SignNow) {
			if j.refused != "" {
				n.Refused = &SignRefused{Why: j.refused}
			}
			if c := j.chosen; c != nil {
				n.Request = c.shown()
				if j.refused == "" {
					n.Service, n.Fingerprint, n.KeyID = c.stem, c.key, c.keyID
				}
			}
		})
		takes := []string{actSignChoose, actSignDrop, actSignOtherProgram}
		if j.chosen != nil && j.refused == "" {
			takes = append(takes, actSignRequestYes)
		}
		if j.refused != "" {
			takes = append(takes, actSignEnd)
		}
		a, err := l.Form(ctx, now, takes...)
		if err != nil {
			return err
		}
		switch a.word {
		case actSignOtherProgram:
			return j.otherProgram()
		case actSignEnd:
			return errEnded
		case actSignRequestYes:
			j.req, j.chosen, j.stem = j.chosen, nil, ""
			return errOtherSteps
		}
		// a dropped file gives a name and no place, so the person chooses it
		c, err := l.choose(ctx, chooseRequest, 0, now, "")
		if err != nil {
			return err
		}
		if c == nil {
			continue
		}
		j.opened++
		j.chosen, j.refused = j.read(l, c)
		// the plan file keeps the name of the service, and it keeps nothing that could be a serial number of a card
		if j.chosen != nil && !mayKeepName(j.program, j.chosen) {
			j.chosen = nil
			why := "The name of the file is the name of the service, and it has six digits or more in a row. Give the file a name without them, such as mesh.csr.pem, and choose it again."
			if j.program == guide.RequestSluis {
				why = "The name of the file has six digits or more in a row, and it is not a name that sluis gave this request. Bring the two files from sluis again, with their names as they are."
			}
			if err := l.Say(ctx, "Rename the request file", why); err != nil {
				return err
			}
		}
		if j.chosen != nil && j.answeredFor(j.chosen.stem) {
			j.chosen = nil
			if err := l.Say(ctx, "Renew it in another way", renewalElsewhere); err != nil {
				return err
			}
		}
	}
}

func (r *request) shown() *SignRequest {
	s := &SignRequest{Service: r.stem, Files: []string{r.stem + "." + handoff.FileCSR}, Subject: r.subject, KeyType: r.keyType}
	if !r.plain() {
		s.Files = append(s.Files, r.stem+"."+handoff.FileProof)
		s.Names = strings.Join(slices.Concat(r.names, r.uris, r.ips), ", ")
		place := placeCards
		switch r.store {
		case string(handoff.StoreSoftware):
			place = "file"
		case string(handoff.StoreKMS):
			place = "cloud"
		}
		s.Lives = &SignLives{Place: place}
	}
	return s
}

// read reads the chosen file, and the proof beside it. why is what ritueel does not take, "" for none.
func (j *signJob) read(l *Leader, c *choice) (_ *request, why string) {
	name := c.way[len(c.way)-1]
	stem := stemOf(name)
	data, err := readSmall(c.spot.Path)
	if err != nil {
		return &request{stem: stem}, refusedDamaged
	}
	var proof []byte
	beside := append(slices.Clone(c.way[:len(c.way)-1]), strings.TrimSuffix(strings.TrimSuffix(name, ".pem"), ".csr")+"."+handoff.FileProof)
	if path, folder, err := l.s.cfg.Places.Path(c.place, beside); err == nil && !folder {
		if proof, err = readSmall(path); err != nil {
			return &request{stem: stem}, refusedDamaged
		}
	}
	switch plain := requestOf(j.program).Limits; {
	case plain && proof != nil:
		return &request{stem: stem}, refusedOtherProgram
	case !plain && proof == nil:
		return &request{stem: stem, csr: data}, refusedNoProof
	}
	r, why := judged(stem, data, proof)
	return r, why
}

// judged reads the facts of a request that the page shows. The ceremony holds it to all its checks before the yes.
func judged(stem string, data, proof []byte) (*request, string) {
	r := &request{stem: stem, csr: data, proof: proof}
	var pub *ecdsa.PublicKey
	var subject []byte
	if proof == nil {
		csr, err := pki.ParsePlainRequestFile(data)
		if err != nil {
			return r, whyNot(data)
		}
		pub, subject = csr.PublicKey(), csr.Subject()
		if r.keyID, err = pki.ShownKeyIdentifier(pub); err != nil {
			return r, refusedKeyType
		}
	} else {
		p, err := handoff.ReadProof(proof)
		if err != nil {
			return r, refusedDamaged
		}
		csr, err := pki.ParseRequestFile(data)
		if err != nil {
			return r, whyNot(data)
		}
		pub, subject = csr.PublicKey(), csr.Subject()
		limits := csr.NameConstraints()
		r.store, r.names, r.uris = string(p.Store), slices.Clone(limits.PermittedDNS), slices.Clone(limits.PermittedURI)
		for _, ip := range limits.PermittedIP {
			r.ips = append(r.ips, ip.String())
		}
	}
	key, err := pki.SPKISHA256(pub)
	if err != nil {
		return r, refusedKeyType
	}
	r.key, r.keyType = inFours(key), pub.Curve.Params().Name
	var name pkix.RDNSequence
	if rest, err := asn1.Unmarshal(subject, &name); err != nil || len(rest) != 0 {
		return r, refusedDamaged
	}
	r.subject = name.String()
	return r, ""
}

// inFours is a fingerprint in groups of four, as the page compares it.
func inFours(s string) string {
	var groups []string
	for len(s) > 4 {
		groups, s = append(groups, s[:4]), s[4:]
	}
	return strings.Join(append(groups, s), " ")
}

// whyNot says whether a request that ritueel cannot read has a key of another kind, or is no request at all.
func whyNot(data []byte) string {
	if b, _ := pem.Decode(data); b != nil {
		data = b.Bytes
	}
	csr, err := x509.ParseCertificateRequest(data)
	if err != nil {
		return refusedDamaged
	}
	if pub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve.Params().Name != "P-384" {
		return refusedKeyType
	}
	return refusedDamaged
}

// stemOf is the name of a service from the name of its request file: lower-case letters, digits and hyphens.
func stemOf(file string) string {
	s := strings.ToLower(file)
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".pem"), ".csr")
	s = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, s)
	s = strings.Trim(s, "-")
	s = s[:min(len(s), 63)]
	if s == "" {
		return "service"
	}
	return s
}

// readSmall reads a file of a request, which is small.
func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // it was opened to read only
	data, err := io.ReadAll(io.LimitReader(f, handoff.MaxFileSize+1))
	if err != nil || len(data) > handoff.MaxFileSize {
		return nil, errors.New("app: the file is no request")
	}
	return data, nil
}

// setLimits takes the names and the use that the certificate of a plain request is for.
func (j *signJob) setLimits(ctx context.Context, l *Leader) error {
	for {
		a, err := l.Form(ctx, j.show(l, func(n *SignNow) { n.Request = j.req.shown() }), actSignLimits)
		if err != nil {
			return err
		}
		limits := limitsOf(a.names, a.ranges, a.use)
		if why := j.fits(limits); why != "" {
			if err := l.Say(ctx, "These limits do not fit the request", why); err != nil {
				return err
			}
			continue
		}
		j.limits = limits
		return nil
	}
}

// limitsOf are the limits that the person typed. The page gives the ranges of addresses apart; at a terminal they stand
// between the names.
func limitsOf(typed, ranges []string, which string) *SignLimits {
	limits := &SignLimits{Which: which}
	for _, n := range typed {
		if isRange(n) {
			limits.Ranges = append(limits.Ranges, n)
		} else {
			limits.Names = append(limits.Names, n)
		}
	}
	limits.Ranges = append(limits.Ranges, ranges...)
	return limits
}

// fits says why the limits cannot be those of the certificate, "" when they can.
func (j *signJob) fits(limits *SignLimits) string {
	use := limits.Which
	if use != "servers" && use != "clients" && use != "both" {
		return "Say whether it is for servers, clients or both."
	}
	pl := pki.PlainLimits{DNS: limits.Names, Servers: use != "clients", Clients: use != "servers"}
	for _, a := range limits.Ranges {
		p, ok := pki.ParseIPRange(a)
		if !ok {
			return "Type a range like 192.0.2.0/24: the first address of the range, a slash and a number."
		}
		pl.IP = append(pl.IP, p)
	}
	if len(pl.DNS) == 0 {
		return "Give at least one name, such as mesh.example.org."
	}
	csr, err := pki.ParsePlainRequestFile(j.req.csr)
	if err != nil {
		return "The request cannot be read."
	}
	if err := csr.CheckLimits(pl); err != nil {
		return "ritueel refuses them for this request: " + err.Error()
	}
	return ""
}

// compare asks whether the service shows the same key. A no signs nothing, and nothing was written: the request can be tried again.
func (j *signJob) compare(ctx context.Context, l *Leader) error {
	for {
		takes := []string{actSignCompared}
		if j.differs {
			takes = []string{actSignEnd}
		}
		a, err := l.Form(ctx, j.show(l, func(n *SignNow) { n.Request = j.req.shown() }), takes...)
		if err != nil {
			return err
		}
		switch {
		case a.word == actSignEnd:
			return errEnded
		case a.same:
			j.compared = true
			return nil
		}
		j.differs = true
	}
}

/* ---- the files of the request in the bundle ---- */

func requestFile(stem, suffix string) string { return "requests/" + stem + "/" + stem + "." + suffix }
func delegationFile(stem string) string      { return "want/delegations/" + stem + ".yaml" }

// answeredFor reports whether the root signed the request of the service: the certificate stands beside it.
func (j *signJob) answeredFor(stem string) bool {
	return j.dir != "" && stem != "" && exists(filepath.Join(j.dir, "requests", stem, stem+".cert.pem"))
}

func (j *signJob) answered() bool {
	return j.req != nil && j.answeredFor(j.req.stem)
}

// delegationText is the wanted file of the delegation: the limits of the certificate.
func (j *signJob) delegationText() string {
	list := func(name string, all []string) string {
		if len(all) == 0 {
			return ""
		}
		quotedAll := make([]string, len(all))
		for i, s := range all {
			quotedAll[i] = quoted(s)
		}
		return name + ": [" + strings.Join(quotedAll, ", ") + "]\n"
	}
	r := j.req
	dns, uris, ips, plain := r.names, r.uris, r.ips, ""
	if r.plain() {
		dns, ips = j.limits.Names, j.limits.Ranges
		plain = "plain_request: true\ncertificates_for: " + j.limits.Which + "\n"
	}
	return "version: 1\ntype: x509-intermediate\nroot: x509\n" + list("permitted_dns_names", dns) + list("permitted_uri_hosts", uris) +
		list("permitted_ip_ranges", ips) + plain
}

// The files of the service that are in the bundle already and say something else than the goal would write.
var (
	errOtherRequest = errors.New("app: another request of the service is in the bundle")
	errOtherLimits  = errors.New("app: the wanted file of the delegation is there with other words")
)

// write puts the request and its delegation into the bundle. A file that is there with the same bytes is used as it is, and one with
// other bytes ends the write before anything changed: the goal replaces and removes only what it wrote itself. It keeps what it wrote,
// for [signJob.unwrite].
func (j *signJob) write() error {
	stem := j.req.stem
	type file struct {
		rel   string
		data  []byte // nil for a file that must not be there
		other error
	}
	files := []file{
		{requestFile(stem, handoff.FileCSR), j.req.csr, errOtherRequest},
		{requestFile(stem, handoff.FileProof), j.req.proof, errOtherRequest},
		{delegationFile(stem), []byte(j.delegationText()), errOtherLimits},
	}
	return change(j.dir, func(w *fsx.Writer) error {
		var missing []file
		for _, f := range files {
			switch have, err := os.ReadFile(filepath.Join(j.dir, f.rel)); {
			case errors.Is(err, fs.ErrNotExist):
				if f.data != nil {
					missing = append(missing, f)
				}
			case err != nil:
				return errNotWritten
			case f.data == nil || !bytes.Equal(have, f.data):
				return f.other
			}
		}
		if folder := "requests/" + stem; !exists(filepath.Join(j.dir, folder)) {
			j.wrote = append(j.wrote, folder)
		}
		for _, f := range missing {
			if err := put(w, j.dir, f.rel, string(f.data)); err != nil {
				return err
			}
			j.wrote = append(j.wrote, f.rel)
		}
		return nil
	})
}

// unwrite takes out of the bundle again what the goal wrote there, which nothing signed.
func (j *signJob) unwrite() error {
	if len(j.wrote) == 0 {
		return nil
	}
	err := change(j.dir, func(*fsx.Writer) error {
		// the folder was noted first and is removed last, when it is empty
		for _, rel := range slices.Backward(j.wrote) {
			if err := os.Remove(filepath.Join(j.dir, rel)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return errNotWritten
			}
		}
		return nil
	})
	if err == nil {
		j.wrote = nil
	}
	return err
}

// readKept reads a request that is in the bundle, when the goal goes on, with the limits of a plain one from its wanted file.
func readKept(dir, stem string) (*request, *SignLimits, error) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = fsys.Close() }()
	csr, err := fsx.ReadFile(fsys, requestFile(stem, handoff.FileCSR))
	if err != nil {
		return nil, nil, err
	}
	proof, err := fsx.ReadFile(fsys, requestFile(stem, handoff.FileProof))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	r, why := judged(stem, csr, proof)
	if why != "" {
		return nil, nil, errors.New("app: the request of the plan cannot be read")
	}
	if !r.plain() {
		return r, nil, nil
	}
	settings, err := wanted.LoadSettings(fsys)
	if err != nil {
		return nil, nil, err
	}
	d, err := wanted.LoadDelegation(fsys, stem, settings)
	if err != nil {
		return nil, nil, err
	}
	limits := &SignLimits{Names: slices.Clone(d.PermittedDNSNames), Which: d.CertificatesFor}
	for _, ip := range d.PermittedIPRanges {
		limits.Ranges = append(limits.Ranges, ip.String())
	}
	return r, limits, nil
}

/* ---- the signature ---- */

// sign writes the request into the bundle, holds it to all the checks of the ceremony, and runs the ceremony.
func (j *signJob) sign(ctx context.Context, l *Leader, step *TouchStep) error {
	if j.req == nil {
		return errors.New("app: there is no request")
	}
	// the step was made with the steps of the goal, before the person said the limits that the yes covers
	with := *step
	with.Sure = j.covers()
	step = &with
	l.Change(step)
	if err := l.settle(ctx, ""); err != nil {
		return err
	}
	if !j.answered() {
		if err := j.check(ctx, l); err != nil {
			return err
		}
		if err := l.Ceremony(ctx, Ceremony{Kind: next.CompanyIntermediate, Phase: PhaseRun, Name: l.Facts().Name, Step: step}); err != nil {
			return err
		}
	}
	return nil
}

// refuse says why the request is not signed, takes it out of the bundle, and ends the goal.
func (j *signJob) refuse(ctx context.Context, l *Leader, lines ...string) error {
	if err := j.unwrite(); err != nil {
		return err
	}
	if err := l.Say(ctx, "ritueel does not sign this request", append(lines, "Nothing was signed, and no card was used.")...); err != nil {
		return err
	}
	return errEnded
}

// check writes the request and plans its ceremony: a request that the plan refuses is taken out again, and the goal ends. The plan
// says which card signs, and the plan file keeps the goal with that card first.
func (j *signJob) check(ctx context.Context, l *Leader) error {
	switch err := j.write(); {
	case errors.Is(err, errOtherRequest):
		return j.refuse(ctx, l, "The files of your root hold another request of the service "+j.req.stem+" already, and ritueel does not change it.")
	case errors.Is(err, errOtherLimits):
		return j.refuse(ctx, l, "The files of your root have other limits for the service "+j.req.stem+" already, and ritueel does not change them.")
	case err != nil:
		return errors.Join(err, j.unwrite())
	}
	p, err := l.plan(ctx, Ceremony{Kind: next.CompanyIntermediate})
	var refused *ceremony.RefusedError
	switch {
	case err != nil && signedOut(err): // the plan of a root in AWS KMS asks the service: sign in again
		j.cloud.signedIn = false
		if err := errors.Join(j.unwrite(), l.Say(ctx, haltTitle, signedOutWords)); err != nil {
			return err
		}
		return errOtherSteps
	case errors.As(err, &refused):
		return j.refuse(ctx, l, refusalWords(refused))
	case errors.Is(err, ceremony.ErrNotBuilt):
		return j.refuse(ctx, l, "What it asks for is not built yet.")
	case err != nil:
		return errors.Join(err, j.unwrite())
	}
	defer func() { _ = p.bundle.Close() }()
	planned := p.c.Plan().Plan.Intermediate
	if planned == nil || planned.Stem != j.req.stem {
		if err := p.bundle.Close(); err != nil {
			return err
		}
		return j.refuse(ctx, l, "Another request waits in the files of your root. Sign or remove that one first, with the command ritueel apply.")
	}
	if len(p.needs.Cards) > 0 && p.needs.Cards[0].Name == j.cards[1] {
		j.cards = []string{j.cards[1], j.cards[0]}
	}
	owner := ""
	for _, o := range l.Facts().Book.Owners {
		if slices.Contains(o.Bundles, j.dir) {
			owner = o.Name
		}
	}
	return l.s.cfg.Keeper.KeepPlan(Plan{Goal: signID, Owner: owner, Dir: j.dir, AgreedAt: l.s.cfg.Now(), Roots: j.cards,
		Request: j.program, Service: j.req.stem})
}

// refusalWords are the words for a request that the ceremony refuses. The text of the engine names no card and no path outside
// the bundle for a request, and says what is wrong with it.
func refusalWords(refused *ceremony.RefusedError) string {
	return "ritueel refused it: " + refused.Error()
}

/* ---- the answer ---- */

func (j *signJob) answerPaths() []string {
	if j.req.plain() {
		return files.PlainAnswerPaths(j.req.stem)
	}
	return files.AnswerPaths(j.req.stem)
}

// save writes the files of the answer into a folder that the person can change.
func (j *signJob) save(ctx context.Context, l *Leader) error {
	at, err := j.folder(l)
	if err != nil {
		return err
	}
	var names []string
	for _, p := range j.answerPaths() {
		names = append(names, p[strings.LastIndex(p, "/")+1:])
	}
	for {
		now := j.show(l, func(n *SignNow) { n.Answer = &SignAnswer{Files: names, SavedIn: at.Name} })
		a, err := l.Form(ctx, now, actSignAnswerPlace, actSignAnswerSave)
		if err != nil {
			return err
		}
		if a.word == actSignAnswerPlace {
			c, err := l.choose(ctx, chooseAnswerPlace, 0, now, "")
			if err != nil {
				return err
			}
			if c != nil && l.still(c, true) {
				at = c.spot
			}
			continue
		}
		if err := j.copyAnswer(at.Path); err != nil {
			if err := l.Say(ctx, "The answer is not saved", "ritueel could not write it there. A file with that name and other words may be there already. Choose another folder."); err != nil {
				return err
			}
			continue
		}
		j.saved = true
		now.Phase = PhaseDone
		l.Show(now)
		select {
		case <-time.After(answerPause):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (j *signJob) copyAnswer(folder string) error {
	fsys, err := fsx.OpenFS(j.dir)
	if err != nil {
		return err
	}
	defer func() { _ = fsys.Close() }()
	for _, rel := range j.answerPaths() {
		data, err := fsx.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		if err := copyFile(filepath.Join(folder, rel[strings.LastIndex(rel, "/")+1:]), data); err != nil {
			return err
		}
	}
	return nil
}

func (j *signJob) install(ctx context.Context, l *Leader) error {
	for {
		in := requestOf(j.program).Install
		a, err := l.Form(ctx, j.withSteps(l, StepSignInstall, in, j.req.stem), actSignInstalled, actSignSaveSteps)
		if err != nil {
			return err
		}
		if a.word == actSignInstalled {
			j.installed = true
			return nil
		}
		if err := j.saveSteps(ctx, l, StepSignInstall, "install", in, j.req.stem); err != nil {
			return err
		}
	}
}

// putBack ends the goal. A card that is not put back now stays on the list of what is left to do.
func (j *signJob) putBack(ctx context.Context, l *Leader, step *CardBackStep) error {
	a, err := l.Form(ctx, Now{Phase: PhaseForm}, actCardBack)
	if err != nil {
		return err
	}
	l.place(step.Card, step.ApartFrom, a.yes)
	return nil
}
