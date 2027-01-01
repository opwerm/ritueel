package ceremony

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the revocation of a card and its step in the run of a change. The plan is made and
// confirmed in one command: it is never saved to be run later.

// revocationPlanDoc is the plan of a revocation of a card, or of the change of named keys (end_keys.go, add_keys.go), as a
// typed value. Signatures is absent when the plan only adds keys.
type revocationPlanDoc struct {
	Version          int64                     `json:"version"`
	Ceremony         string                    `json:"ceremony"`
	Command          string                    `json:"command"`
	MadeAt           string                    `json:"made_at"`
	Ritueel          *buildinfo.Program        `json:"ritueel"`
	CeremonyTime     string                    `json:"ceremony_time"`
	Wanted           []files.FileRef           `json:"wanted"`
	Applies          []Change                  `json:"applies"`
	LastRecordSHA256 string                    `json:"last_record_sha256"`
	Root             *files.PlanRoot           `json:"root"`
	CardRevocation   *files.CardRevocationPlan `json:"card_revocation,omitempty"`
	SubkeyChanges    *files.SubkeyChangesPlan  `json:"subkey_changes,omitempty"`
	Touches          int64                     `json:"touches,omitempty"`
	Signatures       []BindSignature           `json:"signatures,omitempty"`
	BaseSequence     int64                     `json:"base_sequence"`
	TrustSequence    int64                     `json:"trust_sequence"`
}

// readRevocationDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged the shape of its changes,
// signatures and member card_revocation, or subkey_changes.
func readRevocationDoc(own []byte) (*PlanOut, []byte, error) {
	var doc revocationPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	bad := func(why string) (*PlanOut, []byte, error) {
		what := "a revocation of a card"
		if doc.SubkeyChanges != nil {
			what = "the change of day-to-day keys"
		}
		return nil, nil, fmt.Errorf("the plan is not the plan of %s: %s", what, why)
	}
	r := revocationsOf(doc.CardRevocation, doc.SubkeyChanges)
	if doc.Ritueel == nil || doc.Root == nil || r == nil {
		return bad("a member is missing")
	}
	t, err := planTime(doc.CeremonyTime)
	if err != nil {
		return bad(err.Error())
	}
	switch {
	case doc.MadeAt != doc.CeremonyTime || doc.Ceremony != ceremonyName(t):
		return bad("made_at, ceremony_time and ceremony are not one instant")
	case checkProgram(*doc.Ritueel) != nil:
		return bad("ritueel")
	case doc.BaseSequence < firstTrustSequence || doc.TrustSequence <= doc.BaseSequence:
		return bad("base_sequence or trust_sequence")
	case *doc.Root != *changesRoot(r, doc.Root.Test, saysOnCard(r, doc.Root)) || checkRootSigner(r.RootCard, r.DayCard) != nil:
		return bad("root is not the main key that revokes")
	case !slices.Equal(r.Writes, changeWrites(doc.TrustSequence, r.Fingerprint, nil)):
		return bad("writes is not the two files of the next trust set")
	case len(doc.Wanted) != 1 || doc.Wanted[0].Path != wanted.SettingsPath:
		return bad("wanted is not ritueel.yaml alone")
	}
	touches := int64(0)
	if r.RootCard != nil {
		touches = int64(len(r.Subkeys))
	}
	if doc.Touches != touches {
		return bad("touches")
	}
	for _, s := range doc.Signatures {
		if s.NotBefore != doc.CeremonyTime || s.NotAfter != "" || s.Derived || s.Content != nil {
			return bad("a signature is not made at the ceremony time")
		}
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return &PlanOut{
		Name: doc.Ceremony, Time: t, Program: *doc.Ritueel, Wanted: slices.Clone(doc.Wanted), Applies: slices.Clone(doc.Applies),
		CardRevocation: doc.CardRevocation, SubkeyChanges: doc.SubkeyChanges, BindSignatures: slices.Clone(doc.Signatures),
	}, again, nil
}

// revocationsOf is what the one member of the two that is there says.
func revocationsOf(card *files.CardRevocationPlan, named *files.SubkeyChangesPlan) *files.SubkeyRevocations {
	if r := card.Revocations(); r != nil {
		return r
	}
	return named.Revocations()
}

// revocations is what the plan says about the subkeys that it adds and revokes, nil for a plan of another kind.
func (p *PlanOut) revocations() *files.SubkeyRevocations {
	if p == nil {
		return nil
	}
	return revocationsOf(p.CardRevocation, p.SubkeyChanges)
}

// ChangesSubkeys reports whether the plan revokes the subkeys of a lost card, or adds or ends keys that the person named.
func (p *PlanOut) ChangesSubkeys() bool { return p.RevokesCard() || p.NamesKeys() }

// RevokesCard reports whether the plan revokes the subkeys of a lost card.
func (p *PlanOut) RevokesCard() bool { return p != nil && p.CardRevocation != nil }

// RevokeCardIn says which card is lost.
type RevokeCardIn struct {
	// Card is the name of the card file or the serial, and Reason compromised or superseded.
	Card   string
	Reason openpgp.Reason
}

// cardPlan is the plan of a revocation with what it is signed from.
type cardPlan struct {
	out    *PlanOut
	judged *CardRevocation
	copies []wanted.File
	// minFirmware is the oldest firmware of a root card that ritueel.yaml allows.
	minFirmware string
}

// makeCardPlan judges the revocation and makes its plan at the time of env.
func makeCardPlan(ctx context.Context, fsys fsx.FS, in RevokeCardIn, env Env) (*cardPlan, error) {
	now, err := env.now()
	if err != nil {
		return nil, err
	}
	c, err := JudgeCardRevocation(ctx, fsys, in.Card, in.Reason, now)
	if err != nil {
		return nil, err
	}
	return planRevocation(ctx, fsys, c, env)
}

// planRevocation makes the plan of what was judged, of a lost card or of named keys, at the time of the judgement.
func planRevocation(ctx context.Context, fsys fsx.FS, c *CardRevocation, env Env) (*cardPlan, error) {
	t := c.At
	program, err := env.program()
	if err != nil {
		return nil, err
	}
	insp, err := inspect(ctx, fsys)
	if err != nil {
		return nil, err
	}
	facts, err := personalstate.ReadFacts(fsys, insp.State)
	if err != nil {
		return nil, err
	}
	data, err := fsx.ReadFile(fsys, wanted.SettingsPath)
	if err != nil {
		return nil, err
	}
	settings, err := wanted.ParseSettings(wanted.SettingsPath, data)
	if err != nil {
		return nil, fmt.Errorf("a wanted file is refused: %w", err)
	}
	var signer *files.RootSigner
	touches := int64(0)
	if !c.UnderAdopted() && !c.SignsNothing() {
		slots := files.RootCardSlots(c.By.Row)
		card, err := rootCardName(fsys, c.By.CardSerial)
		if err != nil {
			return nil, err
		}
		if slots == nil {
			return nil, fmt.Errorf("the row of the root card of key %s has no slot", c.By.Label)
		}
		signer = &files.RootSigner{Card: card, Serial: c.By.CardSerial, Row: c.By.Row, Slot: slots[1]}
		touches = int64(len(c.Subkeys))
	}
	doc := &revocationPlanDoc{
		Version: files.FormatVersion, Ceremony: ceremonyName(t), Command: files.CommandApply, MadeAt: timeText(t), Ritueel: &program,
		CeremonyTime: timeText(t), Wanted: []files.FileRef{{Path: wanted.SettingsPath, SHA256: files.Digest(data)}},
		LastRecordSHA256: insp.State.End,
		Touches:          touches, BaseSequence: facts.TrustSequence, TrustSequence: facts.NextSequence(),
	}
	writes := changeWrites(doc.TrustSequence, c.By.Fingerprint, nil)
	if n := c.named; n != nil {
		doc.Version = files.ExtendedVersion
		doc.SubkeyChanges = &files.SubkeyChangesPlan{
			Label: c.By.Label, Fingerprint: c.By.Fingerprint, CertificateSHA256: digestHex(c.certificate()), Published: c.present.Published,
			RootCard: signer, Added: n.Added, Ended: n.Ended, LeavesWithout: n.LeavesWithout, Writes: writes,
		}
		for range n.Added { // before the revocations: a key that is added may be revoked too
			doc.Applies = append(doc.Applies, Change{Change: files.ChangeAddSubkey, Object: files.MainKeyObjectPrefix + c.By.Label})
		}
	} else {
		doc.CardRevocation = &files.CardRevocationPlan{
			Card: c.Serial, Reason: c.Reason.Text, Label: c.By.Label, Fingerprint: c.By.Fingerprint,
			CertificateSHA256: digestHex(c.certificate()), Published: c.present.Published, RootCard: signer, Writes: writes,
		}
		if c.By.Role == personalstate.RoleReplaced {
			doc.Version = files.ExtendedVersion
		}
	}
	doc.Root = changesRoot(revocationsOf(doc.CardRevocation, doc.SubkeyChanges), c.state.Test, !c.UnderAdopted())
	for i, s := range c.Subkeys {
		planned, err := openpgp.PlanSubkeyRevocation(c.key, t, s.Fingerprint, c.reasonOf(i))
		if err != nil {
			return nil, fmt.Errorf("the revocation of the subkey %s is not planned: %w", s.Fingerprint, err)
		}
		if r := doc.CardRevocation; r != nil {
			r.Subkeys = append(r.Subkeys, files.RevokedSubkey{Capability: s.Capability, Delegation: s.Delegation, Fingerprint: s.Fingerprint})
		}
		doc.Applies = append(doc.Applies, Change{Change: files.ChangeRevokeSubkey, Object: files.MainKeyObjectPrefix + c.By.Label})
		doc.Signatures = append(doc.Signatures, BindSignature{
			N: int64(i) + 1, Kind: files.KindSubkeyRevocation, Subject: s.Fingerprint, Key: c.By.Fingerprint,
			SigType: files.SigTypeSubkeyRevocation, NotBefore: timeText(t), TBSSHA256: fmt.Sprintf("%x", planned.TBSSHA256),
		})
	}
	own, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, err
	}
	out, err := ReadPlanOut(own)
	if err != nil {
		return nil, ownErr(err, "the plan that was made is refused by its own reader")
	}
	if c.named != nil {
		out.cloudKeys = c.named.cloudKeys
	}
	return &cardPlan{out: out, judged: c, copies: []wanted.File{{Path: wanted.SettingsPath, Data: data}}, minFirmware: settings.Policy.MinFirmware}, nil
}

// PlanCardRevocation judges the revocation and returns the plan of it at the time of env, for a front that shows what it takes
// before the run. It writes nothing. The run of [RunIn.RevokeCard] makes its own plan, and that one is confirmed.
func PlanCardRevocation(ctx context.Context, fsys fsx.FS, in RevokeCardIn, env Env) (*PlanOut, error) {
	c, err := makeCardPlan(ctx, fsys, in, env)
	if err != nil {
		return nil, err
	}
	return c.out, nil
}

// certificate is the certificate of the key that revokes, as the newest trust set holds it.
func (c *CardRevocation) certificate() []byte {
	return c.present.Files[c.By.Fingerprint+personalset.CertificateExt]
}

// rootCardName is the name of the card file of the root card with the serial.
func rootCardName(fsys fsx.FS, serial string) (string, error) {
	ents, err := fsx.ReadDir(fsys, wanted.CardsDir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok || wanted.ValidName(name) != nil {
			continue
		}
		data, err := fsx.ReadFile(fsys, wanted.CardsDir+"/"+e.Name())
		if err != nil {
			return "", err
		}
		c, err := wanted.ParseCard(name, data)
		if err != nil {
			return "", fmt.Errorf("a wanted file is refused: %w", err)
		}
		if c.SerialKey() == serial {
			return name, nil
		}
	}
	return "", refused(ReasonNothingToRevoke, "no card file has the serial %s of the root card of the key that revokes: write it again as it was", serial)
}

// op is the operation of the plan: each revocation in the order of the plan, its line in the journal before the next
// one, and then the next trust set.
func (c *cardPlan) op(r *run) *changeOp {
	j := c.judged
	return &changeOp{plan: c.out, key: j.key, revoke: c, make: func(ctx context.Context, m *changeMaker) ([]byte, error) {
		made := make([]*openpgp.SubkeyRevocation, 0, len(j.Subkeys))
		for i, s := range j.Subkeys {
			next, err := m.next(ctx, files.KindSubkeyRevocation, s.Fingerprint)
			if err != nil {
				return nil, err
			}
			planned, err := openpgp.PlanSubkeyRevocation(j.key, c.out.Time, s.Fingerprint, j.reasonOf(i))
			if err != nil {
				return nil, ownErr(err, "the revocation %d is not planned", i+1)
			}
			if fmt.Sprintf("%x", planned.TBSSHA256) != next.tbs {
				return nil, ownf("the revocation %d is not the one that the plan lists", i+1)
			}
			if m.revoking != nil {
				if err := m.revoking(s); err != nil {
					return nil, err
				}
			}
			rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, m.issuer, planned)
			if err != nil {
				return nil, ownErr(err, "the revocation %d was not made", i+1)
			}
			if err := m.count(next, rev.Signature()); err != nil {
				return nil, err
			}
			made = append(made, rev)
		}
		m.join = func(*openpgp.Extension, []*openpgp.AdoptedBinding) ([]byte, error) {
			in := j.present
			in.Change = MainKeyChange{Key: j.By.Fingerprint, Found: j.found(), Revocations: made}
			set, err := NextMainSet(in)
			if err != nil {
				return nil, err
			}
			m.set = set
			return rootCertificate(set, j.By.Fingerprint)
		}
		return m.merge(ctx, nil)
	}}
}

// found are the subkeys that the run adds, with their packets.
func (c *CardRevocation) found() []openpgp.FoundSubkey {
	if c.named == nil {
		return nil
	}
	return c.named.found
}

// runCardRevocation is the run of [RunIn.RevokeCard] and of [RunIn.Keys]: the plan is made now and goes the way of every
// change.
func (r *run) runCardRevocation() (*Done, error) {
	if r.ctx == nil || r.in.Writer == nil || r.in.Writer.FS == nil {
		return nil, errors.New("ceremony: there is no context or no bundle to run in")
	}
	if r.in.Plan != nil || r.in.Saved {
		return nil, errors.New("ceremony: the revocation of a card makes its own plan")
	}
	if !r.in.Keys.none() && r.in.RevokeCard.Card != "" {
		return nil, errors.New("ceremony: one run revokes a card or changes named keys, not both")
	}
	c, err := r.revocationPlan(r.in.RevokeCard, r.in.Keys, r.in.Env)
	if err != nil {
		return nil, err
	}
	r.in.Plan, r.in.Wanted = c.out, c.copies
	return r.runChange()
}

// revocationPlan makes the plan for the lost card, or for the named keys when there are any.
func (r *run) revocationPlan(card RevokeCardIn, named NamedKeys, env Env) (*cardPlan, error) {
	if !named.none() {
		return makeNamedPlan(r.ctx, r.in.Writer.FS, named, env)
	}
	return makeCardPlan(r.ctx, r.in.Writer.FS, card, env)
}

// revocationAgain is step 3 of the run for a revocation: ritueel.yaml is the one of the copy, the card or the named keys
// are judged again, and the plan made now at the ceremony time of the plan must be the plan, byte for byte.
func (r *run) revocationAgain() (*changeOp, error) {
	var card RevokeCardIn
	if k := r.plan.CardRevocation; k != nil {
		card = RevokeCardIn{Card: k.Card, Reason: reasonOfWord(k.Reason)}
	}
	t, program := r.plan.Time, r.plan.Program
	at := Env{
		Now:  func() time.Time { return t },
		Self: func() (buildinfo.Program, error) { return program, nil },
	}
	c, err := r.revocationPlan(card, r.plan.namedKeys(r.in.Keys.Found), at)
	if err != nil {
		return nil, err
	}
	if err := sameWanted(c.copies, r.copies); err != nil {
		return nil, err
	}
	if c.out.SHA256 != r.plan.SHA256 {
		return nil, refused(ReasonPlanDiffers, "the plan is not the plan that this program makes from the bundle at the ceremony time of the plan; run the command again")
	}
	return c.op(r), nil
}

// revocationSummary says what a revocation did, after its record, and what is due.
func (r *run) revocationSummary(done *Done) {
	what := "Then make the new card with new delegations and ritueel apply; ritueel status says what is due."
	if k := r.plan.CardRevocation; k != nil {
		for _, s := range k.Subkeys {
			r.console.Err("subkey %s, for the delegation %s: capability %s, revoked as %s", s.Fingerprint, jsonset.EscapeExact(s.Delegation), s.Capability, k.Reason)
		}
	} else {
		what = r.namedSummary()
	}
	r.console.Err("nothing was published and your own OpenPGP program was not touched")
	armoured := done.TrustSet + "/" + r.plan.revocations().Fingerprint + ".asc"
	done.NextSteps = []NextStep{
		{NextImportCertificate, "Compare the result with the plan on a second device. Then publish the changed certificate everywhere it is published: " + armoured + " in the bundle."},
		{NextKeepDigest, fmt.Sprintf("Write down the digest of the newest record apart from the bundle, in place of the one before it: %s.", done.RecordSHA256)},
		{NextCommitBundle, commitBundleStep},
		{NextRunStatus, what},
	}
	r.console.Err("next steps:")
	for i, step := range done.NextSteps {
		r.console.Err("%d. %s", i+1, step.Text)
	}
	r.console.Out("%s", done.EndLine)
}

// rootSignerWords says which key signs on which root card: the published key, or the one that a new pair of main keys replaces.
func (p *PlanOut) rootSignerWords() string {
	r, esc, whose := p.revocations(), jsonset.EscapeExact, "the published key"
	if r.Fingerprint != r.Published {
		whose = "the key that your new main keys replace, key"
	}
	return fmt.Sprintf("%s %s signs on the root card %s, serial %s, with %s", whose, esc(r.Label), esc(r.RootCard.Card), esc(r.RootCard.Serial), plural(p.Plan.Touches, "touch", "touches"))
}

// words are the lines of the plan that a person reads before the confirmation.
func (p *PlanOut) revocationWords() []string {
	r, esc := p.CardRevocation, jsonset.EscapeExact
	signer := fmt.Sprintf("the adopted key %s signs with its key file", esc(r.Label))
	if r.RootCard != nil {
		signer = p.rootSignerWords()
	}
	out := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("revokes the subkeys of the card with serial %s, as %s; %s", esc(r.Card), esc(r.Reason), signer),
	}
	for _, s := range r.Subkeys {
		out = append(out, fmt.Sprintf("  %s, delegation %s: subkey %s", esc(s.Capability), esc(s.Delegation), groupedFingerprint(s.Fingerprint)))
	}
	out = append(out,
		"once the new certificate is published, these subkeys stop being valid. The main keys and the subkeys of other cards stay.",
		"the encryption subkey is not revoked: whoever has the card and its user PIN can read the mail encrypted so far. Raise encryption_generation to make a new one.")
	if r.Reason == files.CardReasonSuperseded {
		out = append(out, "for a card that is lost or stolen, use compromised: superseded leaves signatures made before the revocation believed.")
	}
	if p.testKey() {
		out = append(out, TestKeyWords)
	}
	out = append(out, "writes: "+esc(r.Writes[0])+", "+esc(r.Writes[1]))
	limit := p.limit(AcceptedChangeLimit, AcceptedTestChangeLimit)
	if r.RootCard != nil {
		limit = AcceptedRootCardLimit
	}
	return append(out, limit, "plan digest "+esc(p.SHA256))
}
