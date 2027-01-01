package ceremony

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the birth of the new main keys: its typed value, the making and the reading of it, the look at a saved one and the refusal
// to run it.

// The values of the signatures of a birth: the kinds of docs/reference/ceremony-record.md and the OpenPGP signature types.
const (
	kindOpenPGPVouch = "openpgp-vouch"
	sigTypeVouch     = 16 // 0x10
	sigTypeSelf      = 19 // 0x13
	sigTypeRevoke    = 32 // 0x20
)

// The months of a new main key and of a certification of one (docs/reference/transitions.md).
const (
	mainKeyMonths      = 36
	certificationLives = 13
)

// MainKeySignature is one signature of the plan of a birth. Each covers a key that is born in the ceremony, so it is derived.
type MainKeySignature struct {
	N       int64  `json:"n"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	// Key is the label of the key that signs.
	Key       string `json:"key"`
	Reason    string `json:"reason,omitempty"`
	SigType   int64  `json:"sig_type"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after,omitempty"`
	Derived   bool   `json:"derived"`
}

// mainKeyPlanDoc is the plan as a typed value: exactly the members that [MakeMainKeyPlan] writes and [ReadPlanOut] accepts, no others.
// It leaves base_sequence out when there is no trust set yet, as [files.Plan] does: a plan of version 2 has that one form.
type mainKeyPlanDoc struct {
	Version          int64                   `json:"version"`
	Ceremony         string                  `json:"ceremony"`
	Command          string                  `json:"command"`
	MadeAt           string                  `json:"made_at"`
	Ritueel          *buildinfo.Program      `json:"ritueel"`
	CeremonyTime     string                  `json:"ceremony_time"`
	Wanted           []files.FileRef         `json:"wanted"`
	Applies          []Change                `json:"applies"`
	LeavesOut        []LeftOut               `json:"leaves_out,omitempty"`
	LastRecordSHA256 string                  `json:"last_record_sha256"`
	BaseSequence     int64                   `json:"base_sequence,omitempty"`
	TrustSequence    int64                   `json:"trust_sequence"`
	MainKeyBirth     *files.MainKeyBirthPlan `json:"main_key_birth"`
	Signatures       []MainKeySignature      `json:"signatures"`
	Touches          int64                   `json:"touches"`
}

// BearsMainKeys reports whether the plan is the birth of the new main keys: it holds the member main_key_birth.
func (p *PlanOut) BearsMainKeys() bool { return p != nil && p.MainKeyBirth != nil }

// mainKeySignatures are the signatures of a birth at the time t, in the order of the run: for each new key its self-signatures and its
// revocations; then the new published key, when one is born, certifies the new standby; then the certifier, which is the published key of today, each new
// key; then the adopted key, when it certifies, each new key.
func mainKeySignatures(b *files.MainKeyBirthPlan, t time.Time) ([]MainKeySignature, error) {
	end, err := pki.AddMonths(t, mainKeyMonths)
	if err != nil {
		return nil, fmt.Errorf("the end of a new key cannot be computed: %w", err)
	}
	certEnd, err := pki.AddMonths(t, certificationLives)
	if err != nil {
		return nil, fmt.Errorf("the end of a certification cannot be computed: %w", err)
	}
	var out []MainKeySignature
	add := func(kind, subject, key, reason string, sigType int64, notAfter string) {
		out = append(out, MainKeySignature{N: int64(len(out)) + 1, Kind: kind, Subject: subject, Key: key, Reason: reason,
			SigType: sigType, NotBefore: timeText(t), NotAfter: notAfter, Derived: true})
	}
	for _, k := range b.Keys {
		for i := range k.UserIDs {
			add(kindPrimarySelf, userIDWord(k.Label, i+1), k.Label, "", sigTypeSelf, timeText(end))
		}
		for _, r := range b.Reasons {
			add(kindPrimaryRevocation, k.Label, k.Label, r, sigTypeRevoke, "")
		}
	}
	vouch := func(by string, k files.MainKeyPlan) {
		for i := range k.UserIDs {
			add(kindOpenPGPVouch, userIDWord(k.Label, i+1), by, "", sigTypeVouch, timeText(certEnd))
		}
	}
	if len(b.Keys) == 2 {
		vouch(b.Keys[0].Label, b.Keys[1])
	}
	if b.Certifier != nil {
		for _, k := range b.Keys {
			vouch(b.Certifier.Label, k)
		}
	}
	if b.Adopted != nil {
		for _, k := range b.Keys {
			vouch(b.Adopted.Label, k)
		}
	}
	return out, nil
}

// cardTouches is how often the person touches the card of the key: once for each step with the management key and once for each signature that the
// key makes. The adopted key is in a key file and needs none.
func cardTouches(k files.MainKeyPlan, sigs []MainKeySignature) (steps, signatures int) {
	for _, s := range sigs {
		if s.Key == k.Label {
			signatures++
		}
	}
	return len(k.CardSteps), signatures
}

// mainKeyTouches is the number of touches of the whole ceremony.
func mainKeyTouches(b *files.MainKeyBirthPlan, sigs []MainKeySignature) int64 {
	var n int
	for _, k := range b.Keys {
		steps, signatures := cardTouches(k, sigs)
		n += steps + signatures
	}
	if c := b.Certifier; c != nil { // the card of the certifier signs, and changes nothing
		_, signatures := cardTouches(files.MainKeyPlan{Label: c.Label}, sigs)
		n += signatures
	}
	return int64(n)
}

// mainKeyWrites are the files that a birth writes into the bundle, and the names of its revocation files.
func mainKeyWrites(b *files.MainKeyBirthPlan, sequence int64) (writes, revocations []string) {
	set := fmt.Sprintf("trust/%d-*/", sequence)
	for _, k := range b.Keys {
		dir := "roots/" + k.Label + "/"
		writes = append(writes, dir+files.RootJSONFile, dir+"attestation/slot-"+k.Slot+".pem", dir+"attestation/card.pem", dir+"attestation/result.json")
		for _, r := range b.Reasons {
			revocations = append(revocations, "<fingerprint of "+k.Label+">."+r+".asc")
		}
	}
	// a birth that a published key certifies writes the certificates of the new keys only; the others stay as they are
	certificates := []string{b.Keys[0].Label}
	if len(b.Keys) == 2 {
		certificates = []string{b.Keys[0].Label, b.Keys[1].Label}
		if b.Adopted != nil {
			certificates = append([]string{b.Adopted.Label}, certificates...)
		}
	}
	for _, label := range certificates {
		writes = append(writes, set+"<fingerprint of "+label+">.pgp", set+"<fingerprint of "+label+">.asc")
	}
	if softwareBirth(b) {
		writes = append(writes, set+personalset.KeyringFile)
	}
	for _, v := range b.VouchPairs() {
		writes = append(writes, set+"vouches/openpgp-"+v[0]+"-by-"+v[1]+".pgp")
	}
	return writes, revocations
}

// MakeMainKeyPlan builds the plan of the birth of the new main keys from a Found that [Find] made with that change. It reads the clock once, needs no
// key, opens no card and writes nothing.
func MakeMainKeyPlan(f *Found, env Env) (*PlanOut, error) {
	// only the first birth of a person who had no key before has no key that stands before it
	if !f.BearsMainKeys() || f.State == nil || f.Facts == nil || f.Key == nil && !f.mainKeys.plan.NoEarlierKey {
		return nil, errors.New("there is no main key to make, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	doc, err := mainKeyDoc(f, t, program)
	if err != nil {
		return nil, err
	}
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// mainKeyDoc is the plan of the birth that f asks for, at the ceremony time t.
func mainKeyDoc(f *Found, t time.Time, program buildinfo.Program) (*mainKeyPlanDoc, error) {
	due := f.mainKeys
	switch {
	case due.plan.NewPair():
		why, _, err := pairEndsWhy(f.Key, due.plan.Keys[0].Label, due.overlap, t)
		if err != nil {
			return nil, err
		}
		if why != "" {
			return nil, refused(ReasonBirthNotDue, "no new pair of main keys is planned: %s", why)
		}
	case due.plan.Certifier != nil:
		if err := checkStandbyEnds(f, due.plan.Keys[0].Label, due.plan.Adopted != nil, t); err != nil {
			return nil, err
		}
	case due.plan.NoEarlierKey: // no key certifies the published one, and there is no overlap
	default:
		if f.Key.HasEnd && !f.Key.End.After(t) {
			return nil, refused(ReasonBirthNotDue, "the adopted key has ended, so it cannot certify new keys: extend it first")
		}
		if !due.overlap.Time().After(t) {
			return nil, refused(ReasonBirthNotDue, "overlap_until of the published key is %s, and that day is not after this ceremony: write the day the overlap ends, as YYYY-MM-DD, in the root file", due.plan.OverlapUntil)
		}
	}
	end, err := pki.AddMonths(t, mainKeyMonths)
	if err != nil {
		return nil, fmt.Errorf("the end of a new key cannot be computed: %w", err)
	}
	birth := due.plan
	birth.Keys = slices.Clone(due.plan.Keys)
	for i := range birth.Keys {
		birth.Keys[i].Created, birth.Keys[i].Expires = timeText(t), timeText(end)
	}
	sigs, err := mainKeySignatures(&birth, t)
	if err != nil {
		return nil, err
	}
	birth.Writes, birth.RevocationFiles = mainKeyWrites(&birth, f.Facts.NextSequence())
	return &mainKeyPlanDoc{
		Version:          (&files.Plan{MainKeyBirth: &birth}).LowestVersion(),
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		BaseSequence:     f.Facts.TrustSequence,
		TrustSequence:    f.Facts.NextSequence(),
		MainKeyBirth:     &birth,
		Signatures:       sigs,
		Touches:          mainKeyTouches(&birth, sigs),
	}, nil
}

// checkStandbyEnds refuses the plan of the new standby of the label when [standbyEndsWhy] says why it cannot be born at the ceremony time t.
func checkStandbyEnds(f *Found, label string, adopted bool, t time.Time) error {
	why, err := standbyEndsWhy(f.Key, adopted, t)
	if err != nil || why == "" {
		return err
	}
	return refused(ReasonBirthNotDue, "%s, so no new standby is planned. Until then, take key %s out of the root file", why, label)
}

// standbyEndsWhy holds, at the time t, the published key to live as long as its certification of a new standby would, and the adopted key, when it
// certifies, to live at all. It says why not, or "".
func standbyEndsWhy(key *personalstate.State, adopted bool, t time.Time) (string, error) {
	if a := key.Adopted(); adopted && a.HasEnd && !a.End.After(t) {
		return fmt.Sprintf("the adopted key %s ended at %s, so it cannot certify the new standby: it must be extended first, and this version does not build that extension",
			a.Label, timeText(a.End)), nil
	}
	certEnd, err := pki.AddMonths(t, certificationLives)
	if err != nil {
		return "", fmt.Errorf("the end of a certification cannot be computed: %w", err)
	}
	if p := key.Published(); p.HasEnd && p.End.Before(certEnd) {
		return fmt.Sprintf("the published key %s ends at %s, before its certification of the new standby would end, at %s: %s must be extended first, and this version does not build that extension",
			p.Label, timeText(p.End), timeText(certEnd), p.Label), nil
	}
	return "", nil
}

// ReasonBirthNotDue is a birth that cannot be planned at this time.
const ReasonBirthNotDue = "birth-not-due"

// readMainKeyDoc is the reading of the plan by [ReadPlanOut]. files.ReadPlan judged the outline of main_key_birth and applies already.
func readMainKeyDoc(own []byte) (*PlanOut, []byte, error) {
	var doc mainKeyPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of the birth of main keys: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges every member of the typed plan and returns the PlanOut without the bytes and the digest.
func (d *mainKeyPlanDoc) check() (*PlanOut, error) {
	b := d.MainKeyBirth
	switch {
	case d.Version != (&files.Plan{MainKeyBirth: b}).LowestVersion() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || b == nil || len(b.Keys) < 1 || len(b.Keys) > 2:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, and a birth follows a record")
	// the first two keys of a person who had none before are born in a bundle with no trust set, and every other birth follows one
	case (d.BaseSequence == 0) != (b.NoEarlierKey && len(b.Keys) == 2) || d.BaseSequence < 0 || d.TrustSequence <= d.BaseSequence:
		return nil, errors.New("base_sequence or trust_sequence")
	}
	t, err := planTime(d.CeremonyTime)
	if err != nil {
		return nil, err
	}
	if d.Ceremony != ceremonyName(t) {
		return nil, errors.New("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return nil, fmt.Errorf("ritueel: %w", err)
	}
	if err := checkMainKeyBirth(b, t); err != nil {
		return nil, fmt.Errorf("main_key_birth.%w", err)
	}
	rootName, ok := d.wantedRoot()
	if !ok {
		return nil, errors.New("wanted is not ritueel.yaml, the card files of the birth, want/openpgp.yaml when the bundle has it, and the root file")
	}
	for i, k := range b.Keys {
		if len(d.Applies) != len(b.Keys) || d.Applies[i] != (Change{Change: files.ChangeMakeMainKey, Object: rootName + "/" + k.Label}) {
			return nil, errors.New("applies is not the birth of the keys")
		}
	}
	sigs, err := mainKeySignatures(b, t)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(d.Signatures, sigs) {
		return nil, errors.New("signatures are not the signatures of the birth of these keys, in their order")
	}
	if d.Touches != mainKeyTouches(b, sigs) {
		return nil, errors.New("touches is not the number of the steps and signatures of the cards")
	}
	if writes, revocations := mainKeyWrites(b, d.TrustSequence); !slices.Equal(b.Writes, writes) || !slices.Equal(b.RevocationFiles, revocations) {
		return nil, errors.New("main_key_birth.writes or revocation_files")
	}
	if err := d.checkLeavesOut(rootName); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:              d.Ceremony,
		Time:              t,
		Program:           *d.Ritueel,
		RootName:          rootName,
		Wanted:            slices.Clone(d.Wanted),
		Applies:           slices.Clone(d.Applies),
		LeavesOut:         slices.Clone(d.LeavesOut),
		MainKeyBirth:      b,
		MainKeySignatures: slices.Clone(d.Signatures),
		Touches:           d.Touches,
	}, nil
}

// checkMainKeyBirth judges the members of main_key_birth at the ceremony time t, writes and revocation_files apart. Its error starts with the member.
func checkMainKeyBirth(b *files.MainKeyBirthPlan, t time.Time) error {
	label := func(s string) bool { return len(s) == 1 && s[0] >= 'A' && s[0] <= 'Z' }
	fingerprint := func(s string) bool { return len(s) == 40 && strings.Trim(s, "0123456789abcdef") == "" }
	one, pair := len(b.Keys) == 1, b.NewPair()
	switch {
	case len(b.Keys) < 1 || len(b.Keys) > 2:
		return errors.New("keys are not one key or two")
	case one && b.Certifier == nil:
		return errors.New("certifier is missing: a birth of one key is certified by the published key")
	case pair && (b.Adopted != nil || b.NoEarlierKey):
		return errors.New("certifier is beside adopted or no_earlier_key in a birth of two keys: the published key alone certifies a new pair")
	case b.NoEarlierKey && b.Adopted != nil:
		return errors.New("adopted is absent beside no_earlier_key")
	case !one && !pair && b.Adopted == nil && !b.NoEarlierKey:
		return errors.New("adopted is missing")
	case b.ForSoftware && b.Certifier != nil:
		return errors.New("for_software is only in the first birth of two keys: a new standby or a new pair of a software key is not built")
	}
	adopted, certifier := files.MainKeyAdopted{}, files.MainKeyCertifier{}
	if b.Adopted != nil {
		adopted = *b.Adopted
		if !label(adopted.Label) || !fingerprint(adopted.Fingerprint) {
			return errors.New("adopted is not a label and a fingerprint")
		}
		if adopted.Ends != "" {
			if end, err := planTime(adopted.Ends); err != nil || !end.After(t) {
				return errors.New("adopted.ends is not a time after the ceremony")
			}
		}
	}
	if b.Certifier != nil {
		certifier = *b.Certifier
		slots := files.RootCardSlots(certifier.Row)
		switch {
		case !label(certifier.Label) || !fingerprint(certifier.Fingerprint) || certifier.Label == adopted.Label || certifier.Fingerprint == adopted.Fingerprint:
			return errors.New("certifier is not another key than the adopted one, with a label and a fingerprint")
		case wanted.ValidName(certifier.Card) != nil || certifier.Serial == "" || wanted.SerialKey(certifier.Serial) != certifier.Serial:
			return errors.New("certifier is not on a root card with a serial")
		case certifier.Row < wanted.FirstBundleRow || certifier.Row > wanted.LastRow || slots == nil || certifier.Slot != slots[1]:
			return errors.New("certifier has no row and slot of a root card")
		}
	}
	if one {
		if b.OverlapUntil != "" {
			return errors.New("overlap_until is only in a birth of two keys")
		}
	} else if b.NoEarlierKey {
		if b.OverlapUntil != "" {
			return errors.New("overlap_until is absent beside no_earlier_key")
		}
	} else if day, err := time.Parse(time.DateOnly, b.OverlapUntil); err != nil || !day.After(t) {
		return errors.New("overlap_until is not a day after the ceremony")
	}
	if !slices.Equal(b.Reasons, reasonWords(b.Reasons)) || slices.ContainsFunc(b.Reasons, func(w string) bool { _, ok := reasonOf(w); return !ok }) ||
		len(slices.Compact(slices.Sorted(slices.Values(b.Reasons)))) != len(b.Reasons) {
		return errors.New("reasons are not compromised and superseded, then others once each")
	}
	end, err := pki.AddMonths(t, mainKeyMonths)
	if err != nil {
		return errors.New("keys: the end is outside the years 1 to 9999")
	}
	for i, k := range b.Keys {
		role := []wanted.KeyRole{wanted.RolePublished, wanted.RoleStandby}[i]
		if one {
			role = wanted.RoleStandby
		}
		bad := func(member string) error { return fmt.Errorf("keys[%d].%s", i+1, member) }
		switch {
		case !label(k.Label) || k.Label == adopted.Label || k.Label == certifier.Label || i > 0 && k.Label == b.Keys[0].Label:
			return bad("label")
		case k.Role != string(role):
			return bad("role")
		case b.ForSoftware && (len(k.UserIDs) != 1 || !openpgp.IsReleaseUserID(k.UserIDs[0], k.Label)):
			return bad("user_ids")
		case wanted.ValidName(k.Card) != nil || k.Card == certifier.Card || i > 0 && k.Card == b.Keys[0].Card:
			return bad("card")
		case k.Serial == "" || wanted.SerialKey(k.Serial) != k.Serial || k.Serial == certifier.Serial || i > 0 && k.Serial == b.Keys[0].Serial:
			return bad("serial")
		case k.Row < wanted.FirstBundleRow || k.Row > wanted.LastRow:
			return bad("row")
		case k.Slot != files.RootCardSlots(k.Row)[1]:
			return bad("slot")
		case k.Algorithm != files.MainKeyAlgorithm:
			return bad("algorithm")
		case k.PINPolicy != files.MainKeyPINPolicy:
			return bad("pin_policy")
		case k.TouchPolicy != files.MainKeyTouchPolicy:
			return bad("touch_policy")
		case k.Created != timeText(t):
			return bad("created")
		case k.Expires != timeText(end):
			return bad("expires")
		case !userIDsHold(k.UserIDs):
			return bad("user_ids")
		case !reflect.DeepEqual(k.Needs, files.NeedsOfMainKey()):
			return bad("needs")
		case !files.SealedCardFits(k.SealedFile, k.Card):
			return bad("sealed_file")
		case !slices.Equal(k.CardSteps, files.StepsOfMainKey(k.HalfBorn != nil)):
			return bad("card_steps")
		case k.HalfBorn != nil && (!label(k.HalfBorn.Label) || fsx.CheckName(k.HalfBorn.Ceremony) != nil ||
			k.HalfBorn.PublicKeySHA256 != "" && !hexDigest(k.HalfBorn.PublicKeySHA256)):
			return bad("half_born")
		}
	}
	for i, l := range b.LeftBehind {
		same := func(o files.LeftBehindKey) bool { return o.Serial == l.Serial && o.Slot == l.Slot }
		if !label(l.Label) || fsx.CheckName(l.Ceremony) != nil || wanted.ValidName(l.Card) != nil ||
			l.Serial == "" || wanted.SerialKey(l.Serial) != l.Serial || len(l.Slot) != 2 || strings.Trim(l.Slot, "0123456789abcdef") != "" ||
			l.PublicKeySHA256 != "" && !hexDigest(l.PublicKeySHA256) || slices.ContainsFunc(b.LeftBehind[:i], same) ||
			l.Serial == certifier.Serial || slices.ContainsFunc(b.Keys, func(k files.MainKeyPlan) bool { return k.Serial == l.Serial }) {
			return fmt.Errorf("left_behind[%d]", i+1)
		}
	}
	return nil
}

// hexDigest reports whether s is 64 lower-case hex digits, as a plan writes the digest of a public key.
func hexDigest(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

// userIDsHold reports whether the list is 1 to the most user IDs of a key, each a text with no control character, none twice.
func userIDsHold(ids []string) bool {
	if len(ids) == 0 || len(ids) > wanted.MaxKeyUserIDs {
		return false
	}
	for i, s := range ids {
		if s == "" || strings.ContainsFunc(s, unicode.IsControl) || slices.Contains(ids[:i], s) {
			return false
		}
	}
	return true
}

// wantedRoot reports whether wanted is ritueel.yaml, the card files of the birth, want/openpgp.yaml when it is there and one root file, in path order, and
// returns the name of the root file.
func (d *mainKeyPlanDoc) wantedRoot() (string, bool) {
	var cards []string
	for _, k := range d.MainKeyBirth.Keys {
		cards = append(cards, wanted.CardsDir+"/"+k.Card+".yaml")
	}
	if c := d.MainKeyBirth.Certifier; c != nil {
		cards = append(cards, wanted.CardsDir+"/"+c.Card+".yaml")
	}
	var paths []string
	root, users := "", 0
	for _, w := range d.Wanted {
		name, ok := strings.CutPrefix(w.Path, wanted.RootsDir+"/")
		name, yaml := strings.CutSuffix(name, ".yaml")
		switch {
		case ok && yaml && wanted.ValidName(name) == nil && root == "":
			root = name
		case w.Path == wanted.UserIDsPath:
			users++
		}
		if !files.IsDigest(w.SHA256) {
			return "", false
		}
		paths = append(paths, w.Path)
	}
	need := append(slices.Clone(cards), wanted.SettingsPath, wanted.RootsDir+"/"+root+".yaml")
	if users == 1 {
		need = append(need, wanted.UserIDsPath)
	}
	slices.Sort(need)
	return root, root != "" && slices.Equal(paths, need)
}

// checkLeavesOut judges leaves_out: what the plan of a later ceremony of the adopted key leaves out, in its order.
func (d *mainKeyPlanDoc) checkLeavesOut(rootName string) error {
	if len(d.LeavesOut) > wanted.MaxPersonalDelegations+2+maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		stage, name, ok := bindLeftOutPlace(l, rootName)
		if !ok {
			return fmt.Errorf("leaves_out[%d] is not something that this plan leaves out, with the reason of its kind", i+1)
		}
		if stage < prevStage || (stage == prevStage && name <= prevName) {
			return errors.New("leaves_out is not in its order")
		}
		prevStage, prevName = stage, name
	}
	return nil
}

// checkMainKeyStale refuses a saved plan of a birth that is not what the bundle asks for now: the plan is made again at its own ceremony time, and
// every byte of it must be the same. So a change of the root file, of a card file, of the adoption of a card or of the history is seen.
func checkMainKeyStale(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	p, err := ReadPlanOut(plan.JSON)
	if err != nil {
		return fmt.Errorf("the plan is refused by its reader, and nothing was written: %w", err)
	}
	found, err := Find(ctx, FindInput{FS: fsys, Now: env.Now})
	if err != nil {
		return err
	}
	stale := refused(ReasonPlanStale, "the plan makes new main keys as the bundle asked when it was made, and a wanted file, the adoption of a root card or the history has changed since")
	if !found.BearsMainKeys() || found.State == nil || found.Facts == nil {
		return stale
	}
	doc, err := mainKeyDoc(found, p.Time, p.Program)
	if err != nil {
		return err
	}
	again, err := canonjson.Marshal(doc)
	if err != nil {
		return fmt.Errorf("the plan cannot be written again: %w", err)
	}
	if string(again) != string(p.JSON) {
		return stale
	}
	return nil
}

// RefuseMainKeys is apply of the birth of the new main keys, which this version does not run. A saved plan that the bundle no longer asks for is
// refused as stale; every other one, and a direct apply (plan is nil), as not built. It reads the bundle, asks for nothing, opens no card and no key
// file, and writes nothing.
func RefuseMainKeys(ctx context.Context, fsys fsx.FS, env Env, plan *PlanOut) error {
	if plan != nil {
		if err := checkMainKeyStale(ctx, fsys, env, plan); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: the birth of new main keys on root cards; this version makes its plan (apply --plan-only) and does not run it; nothing was asked, no card was opened and nothing was written", ErrNotBuilt)
}
