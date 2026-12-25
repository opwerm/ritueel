package ceremony

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/wanted"
)

// This file holds a saved plan of an adoption to the export and the wanted files that it was made from. The reader
// of a saved plan ([ReadPlanOut]) checks the shape of the plan and nothing of its truth: a plan whose digest the
// person confirmed says what will be signed only if the signatures that it lists are the ones that the exported
// file and the wanted files give. [VerifyAdoptionPlan] makes that so, with the same code that made the plan, and
// it is the only way to a [VerifiedAdoption], which is the only thing that [MakeAdoption] takes.

// The reason codes of a saved plan of an adoption that is refused before anything is written (exit code 3), beside
// ReasonClockBehind.
const (
	// ReasonExportChanged is an exported file whose SHA-256 is not the one that the plan holds.
	ReasonExportChanged = "export-changed"
	// ReasonWantedChanged is a copy of a wanted file that is missing, has another digest than the plan lists, or
	// that its reader refuses, or a copy that the plan does not list.
	ReasonWantedChanged = "wanted-changed"
	// ReasonPlanDiffers is a saved plan that says something else than the adoption that the exported file and
	// the wanted copies give at the ceremony time of the plan.
	ReasonPlanDiffers = "plan-differs"
	// ReasonExpiryPassed is a clock at or after the end that the plan gives the key: the signatures would give a
	// key that has ended already.
	ReasonExpiryPassed = "expiry-passed"
	// ReasonPlanTooOld is a plan older than [MaxAdoptionPlanAge].
	ReasonPlanTooOld = "plan-too-old"
)

// MaxAdoptionPlanAge is the oldest that a plan of an adoption may be when it is run. Every signature of the plan is
// dated at its ceremony time, and what the person confirmed was the state of the exported file, the wanted files
// and the clock of that moment. A plan that waits longer asks the person to rely on a confirmation about which the
// machine, the file and the story have changed, and it dates signatures of a key that people will trust further and
// further back from the day they are published. A day is enough for a person who made the plan to run it at the
// desk, and a plan that is older is made again: it costs nothing, and holds no secret.
const MaxAdoptionPlanAge = 24 * time.Hour

// VerifiedAdoption is a saved plan of an adoption that [VerifyAdoptionPlan] has held to the exported file and the
// wanted copies: the plan that was confirmed, which is the plan as its own bytes read (the value is a copy of its
// own, and the bytes whose digest a person confirms are the ones that it holds), the key as read from the export
// again, and the parameters and planned signatures that the same code gave at the ceremony time of the plan. Its
// members are unexported, so that the only value that [MakeAdoption] takes is one that the verification made.
//
// It holds the secret of the exported key in the form it had in the file, inside the key that was read from it, until
// it is wiped. For an export that is NOT protected that secret is plaintext, in the value and in the buffer that the
// caller read the export into, from the verification on; the caller clears its buffer when it has no more use for
// it. [MakeAdoption] wipes the value on every path except the one that lets a person try again (a wrong passphrase of
// the exported file, found before anything is written); a caller that does not go on to make (a person who does not
// confirm, a stop before the make step) calls [VerifiedAdoption.Wipe]; and a value that nobody wiped is wiped by a
// cleanup when it is collected, which is a last resort and not a promise of when. It is used once: after a make or
// a wipe the make step refuses it.
type VerifiedAdoption struct {
	plan        *PlanOut
	fk          *openpgp.ForeignKey
	built       *adoptionBuilt
	places      map[string]int // the SHA-256 of the text of a user ID, in hexadecimal, to its place in the plan, from 1
	created     time.Time
	fingerprint string
	root        files.PlanRoot
	spent       atomic.Bool
}

// Plan is the plan that was verified, read again from the bytes that the value keeps, as the strict reader gives
// it: a new value on every call, so that nothing a caller changes in it reaches the make step, which reads only what
// no caller can reach. It is nil for a value that holds no plan.
func (v *VerifiedAdoption) Plan() *PlanOut {
	if v == nil || v.plan == nil {
		return nil
	}
	p, err := ReadPlanOut(v.plan.JSON)
	if err != nil {
		return nil
	}
	return p
}

// ErrExportPassphrase marks a passphrase of the exported file that did not open it. It is found before anything is
// written, by [VerifiedAdoption.CheckExportPassphrase] and by [MakeAdoption] (which then does not spend the verified
// value): a caller makes its source forget the passphrase of the role [software.Import] and asks again.
var ErrExportPassphrase = errors.New("the passphrase of the exported file did not open it")

// ExportPassphraseError is the error that says it, with the words of what stands: nothing was written. It matches
// [ErrExportPassphrase] and the error of the key store or of the reader that it wraps, and its text holds no byte
// of a passphrase or of the key.
type ExportPassphraseError struct {
	err error
}

// Error says that the passphrase of the exported file is wrong or the file is damaged (the standard cannot tell the two
// apart), and that nothing was written.
func (e *ExportPassphraseError) Error() string {
	return "the passphrase of the exported file is wrong, or the exported file is damaged; nothing was written, the key directory is as it was and the verified plan is not spent: make the source forget that passphrase and ask again"
}

// Unwrap returns [ErrExportPassphrase] and the cause.
func (e *ExportPassphraseError) Unwrap() []error { return []error{ErrExportPassphrase, e.err} }

// CheckExportPassphrase tries the passphrase of the exported file, for the caller to use BEFORE it opens an attempt, so
// that a typing mistake costs nothing: for an export that is protected it asks src for the passphrase with the role
// [software.Import], opens the secret of the key with it, and wipes what it opened at once; for an export that is not
// protected it says so (protected is false) and asks nothing. A passphrase that did not open the file is an
// [*ExportPassphraseError]. It writes nothing and keeps nothing: the passphrase is cleared, and what was opened is
// wiped with the limits that [openpgp.ForeignSecret.Wipe] names.
//
// It decrypts the secret of the key, which nothing before the confirmation does, so it takes the digest that the person
// confirmed ([AdoptMakeIn.Confirmed]) and holds it to the plan as the make step does: anything else is
// [ErrNotConfirmed], and nothing is asked. The value is not safe for two users at once, so the call takes the used
// mark while it runs: a value that a make step is running or has made is refused, and nothing is touched. The
// passphrase that opened the file is the one that [MakeAdoption] will ask for again through the store, so the source
// should be the session of the ceremony, which remembers it.
func (v *VerifiedAdoption) CheckExportPassphrase(ctx context.Context, src software.PassphraseSource, confirmed string) (protected bool, err error) {
	if ctx == nil || v == nil || v.plan == nil || v.fk == nil || isNilValue(src) {
		return false, errors.New("there is no verified plan or no source of passphrases, so the passphrase of the exported file is not tried")
	}
	if !confirmsPlan(confirmed, v.plan.SHA256) {
		return false, fmt.Errorf("%w: what was passed is not the digest of the verified plan, so no passphrase is asked", ErrNotConfirmed)
	}
	if !v.spent.CompareAndSwap(false, true) {
		return false, errors.New("the verified plan is being made or was made already, so the passphrase of the exported file is not tried")
	}
	defer v.spent.Store(false)
	if v.fk.Wiped() {
		return false, errors.New("the verified plan was wiped, so the passphrase of the exported file is not tried")
	}
	if v.fk.Primary.Secret != openpgp.SecretProtected {
		return false, nil
	}
	pass, err := src.Passphrase(ctx, software.Purpose{Label: v.plan.Adoption.Label, File: software.FileOpenPGP, Role: software.Import})
	defer clear(pass)
	if err != nil {
		return true, fmt.Errorf("the passphrase of the exported file was not given: %w", err)
	}
	if err := software.CheckPassphraseFor(software.Import, pass); err != nil {
		return true, err
	}
	secret, err := v.fk.OpenSecret(pass)
	if err != nil {
		if errors.Is(err, openpgp.ErrWrongPassphrase) {
			return true, &ExportPassphraseError{err: err}
		}
		return true, fmt.Errorf("the secret of the exported file could not be opened: %w", err)
	}
	secret.Wipe()
	return true, nil
}

// Wipe clears the secret that the verified value holds (the key read from the exported file) as far as Go allows:
// [openpgp.ForeignKey.Wipe] clears the buffer that holds it, and the copies that the standard library and the
// garbage collector made while the file was read are out of reach. It is safe to call more than once. The bytes
// of the exported file that the caller read are the caller's to clear.
func (v *VerifiedAdoption) Wipe() {
	if v != nil {
		v.fk.Wipe()
	}
}

// VerifyAdoptionPlan holds the saved plan p of an adoption to the exported file, to the copies of the wanted files
// from the folder of the plan and to the bundle as it stands, and returns the value that the make step takes.
// export is the bytes of the exported file as [ReadExportFile] read them again for this run; copies are the copies of
// the wanted files that the plan folder holds; leavesOut is what [Find] gives NOW, for the bundle as it stands at the
// run, as the plan step got it (the delegations, the encryption of the root and the requests that an adoption leaves
// out), and never the plan's own value, which would compare the plan with itself; env gives the clock. It writes nothing, opens no secret, asks no passphrase and starts no program. The checks
// run in this order, and the first that fails is one refusal (exit code 3) with its reason code and a text that says
// which member differs and shows no byte of the key or of a user ID:
//
//  0. the plan is read again from its own bytes ([PlanOut.JSON]) with the strict reader, and must equal the value
//     that was passed, with the digest that its bytes have; everything that is used afterwards comes from that
//     reading, which the returned value keeps as its own, so that no value that was built by hand and no later
//     change of the caller's value reaches the make step;
//  1. the clock: behind the ceremony time of the plan ([ReasonClockBehind]); more than [MaxAdoptionPlanAge] after
//     it ([ReasonPlanTooOld]); at or after the end that the plan gives the key ([ReasonExpiryPassed]);
//  2. the SHA-256 of the exported file is the plan's ([ReasonExportChanged]);
//  3. the copies of the wanted files are exactly the files that the plan lists, each with the digest that it
//     lists, re-computed here and not taken from a field, and each read again by its own reader
//     ([ReasonWantedChanged]);
//  4. the adoption is built again from the export that was read again and the copies, with the code that made the
//     plan and the ceremony time OF THE PLAN, never the clock; a refusal of that code is passed on as it is;
//  5. the SHA-256 of the certificate that the reader assembled is the plan's, and the rebuilt member adoption and
//     every signature (kind, subject, the digest of what it signs and everything it says) are the saved ones, byte
//     for byte in the canonical form of the plan; the root of the plan is the adopted key in a software key file
//     that can be copied; and leaves_out is, entry for entry, what leavesOut says, with the entry for the
//     encryption of the root rebuilt from the copy of the root file ([ReasonPlanDiffers]).
//
// What is NOT checked here, and stays with the caller: the digest of the program that made the plan against the
// program that runs, the trust sequence of the plan, and the state of the bundle against the plan (a trust set, a
// record or an attempt that stands now). No value is returned with an error, and the key that was read is wiped on
// every failure. The secret of the key stays in the returned value until it is wiped (see [VerifiedAdoption]); the
// caller clears export and the copies when it has no more use for them.
func VerifyAdoptionPlan(p *PlanOut, export []byte, copies []wanted.File, leavesOut []LeftOut, env Env) (*VerifiedAdoption, error) {
	if p == nil || len(p.JSON) == 0 {
		return nil, errors.New("there is no plan read by ReadPlanOut, so nothing is verified, and nothing was written")
	}
	own, err := ReadPlanOut(p.JSON)
	if err != nil || !own.Adopts() || own.SHA256 != files.Digest(own.JSON) || !reflect.DeepEqual(own, p) {
		return nil, errors.New("the plan is not the plan of an adoption that its own bytes read as, so nothing is verified, and nothing was written")
	}
	p = own
	a := p.Adoption
	now, err := env.now()
	if err != nil {
		return nil, err
	}
	if err := checkAdoptionClock(p, now); err != nil {
		return nil, err
	}
	if got := files.Digest(export); got != a.ExportSHA256 {
		return nil, refused(ReasonExportChanged, "the exported file is not the one that the plan was made from: its SHA-256 differs from the plan's")
	}
	w, encryption, err := adoptWantedFromCopies(p, copies)
	if err != nil {
		return nil, err
	}
	fk, err := readExport(export)
	if err != nil {
		return nil, err
	}
	built, err := adoptionBuild(w, fk, files.Digest(export), p.Time)
	if err != nil {
		fk.Wipe()
		return nil, err
	}
	root := files.PlanRoot{Label: built.adoption.Label, Store: storeSoftware, OpenPGP: built.adoption.Fingerprint, Test: w.Test, Copyable: true}
	if err := builtEqualsPlan(p, built, fk, root, encryption, leavesOut); err != nil {
		fk.Wipe()
		return nil, err
	}
	created, err := time.Parse(time.RFC3339, a.Created)
	if err != nil {
		fk.Wipe()
		return nil, errors.New("the creation time of the key in the plan is not a time, so it is not verified, and nothing was written")
	}
	places := make(map[string]int, len(built.entries))
	for k, e := range built.entries {
		places[digestHex([]byte(e.text))] = k + 1
	}
	v := &VerifiedAdoption{plan: p, fk: fk, built: built, places: places, created: created.UTC(), fingerprint: built.adoption.Fingerprint, root: root}
	runtime.AddCleanup(v, func(k *openpgp.ForeignKey) { k.Wipe() }, fk)
	return v, nil
}

// adoptionClockProblem holds the clock to the plan: not behind its ceremony time, not more than [MaxAdoptionPlanAge]
// after it, and before the end that the plan gives the key. It returns the reason code and the words of what is wrong,
// with no word about what was written, and "" when the clock fits.
func adoptionClockProblem(p *PlanOut, now time.Time) (reason, msg string) {
	end, err := time.Parse(time.RFC3339, p.Adoption.ValidUntil)
	switch {
	case err != nil:
		return ReasonPlanDiffers, "the end of the key in the plan is not a time"
	case now.Before(p.Time):
		return ReasonClockBehind, fmt.Sprintf("the clock shows %s, which is before the ceremony time of the plan, %s", timeText(now), timeText(p.Time))
	case now.Sub(p.Time) > MaxAdoptionPlanAge:
		return ReasonPlanTooOld, fmt.Sprintf("the plan was made at %s and the clock shows %s, which is more than %d hours later; make the plan again", timeText(p.Time), timeText(now), int(MaxAdoptionPlanAge/time.Hour))
	case !end.After(now):
		return ReasonExpiryPassed, fmt.Sprintf("the clock shows %s, which is not before the end that the plan gives the key, %s", timeText(now), p.Adoption.ValidUntil)
	}
	return "", ""
}

// checkAdoptionClock is the refusal of a clock that does not fit the plan, before anything is written (exit code 3).
// The make step asks it again at its input, since a person confirms between the two.
func checkAdoptionClock(p *PlanOut, now time.Time) error {
	if reason, msg := adoptionClockProblem(p, now); reason != "" {
		return refused(reason, "%s", msg)
	}
	return nil
}

// adoptWantedFromCopies reads the copies of the wanted files that the plan lists, with the readers of the wanted
// files, and holds them to the plan: the copies are exactly the listed files, each with the digest that the plan
// lists (made again from its bytes), and what they say is one adoption of the one key of the root file.
func adoptWantedFromCopies(p *PlanOut, copies []wanted.File) (w adoptWanted, encryption bool, err error) {
	bad := func(format string, args ...any) (adoptWanted, bool, error) {
		return adoptWanted{}, false, refused(ReasonWantedChanged, format, args...)
	}
	byPath := make(map[string]wanted.File, len(copies))
	for _, c := range copies {
		if _, dup := byPath[c.Path]; dup {
			return bad("the copies of the wanted files hold %s twice", jsonset.EscapeExact(c.Path))
		}
		byPath[c.Path] = c
	}
	if len(copies) != len(p.Wanted) {
		return bad("the folder of the plan holds %d copies of wanted files and the plan lists %d", len(copies), len(p.Wanted))
	}
	var out adoptWanted
	var haveSettings, haveRoot bool
	for _, l := range p.Wanted {
		c, ok := byPath[l.Path]
		if !ok || files.Digest(c.Data) != l.SHA256 {
			return bad("the plan lists %s and the copy of it is missing or has another digest", jsonset.EscapeExact(l.Path))
		}
		switch l.Path {
		case wanted.SettingsPath:
			s, err := wanted.ParseSettings(l.Path, c.Data)
			if err != nil || !s.Valid() || !s.Personal || s.Person == nil {
				return bad("%s is not read by its reader as the settings of a personal bundle", jsonset.EscapeExact(l.Path))
			}
			out.Person, haveSettings = *s.Person, true
		case wanted.UserIDsPath:
			u, err := wanted.ParseUserIDs(c.Data)
			if err != nil {
				return bad("%s is not read by its reader", jsonset.EscapeExact(l.Path))
			}
			out.Users = u.Entries()
		case wanted.RootsDir + "/" + p.RootName + ".yaml":
			r, err := wanted.ParseRoot(p.RootName, c.Data)
			if err != nil || !r.Valid() || r.Kind != wanted.RootOpenPGP {
				return bad("%s is not read by its reader as an OpenPGP root", jsonset.EscapeExact(l.Path))
			}
			keys := r.Keys()
			if len(keys) != 1 || keys[0].Role != wanted.RoleAdopted {
				return bad("%s does not list one adopted key", jsonset.EscapeExact(l.Path))
			}
			out.Key, out.Reasons, out.Root, out.Test, haveRoot = keys[0], r.RevocationReasons(), l.Path, r.Test, true
			encryption, _ = r.Encryption()
		default:
			return bad("the plan lists %s, which an adoption does not use", jsonset.EscapeExact(l.Path))
		}
	}
	if !haveSettings || !haveRoot {
		return bad("ritueel.yaml or the root file is missing")
	}
	if len(p.Applies) != 1 || p.Applies[0] != (Change{Change: changeAdopt, Object: p.RootName + "/" + out.Key.Label}) {
		return bad("the change of the plan is not the adoption of the key of the root file")
	}
	return out, encryption, nil
}

// builtEqualsPlan holds what was built again to what the plan says: the certificate digest, the member adoption and
// each signature, each in the canonical form of the plan, so that "equal" is "the same bytes in the file".
func builtEqualsPlan(p *PlanOut, built *adoptionBuilt, fk *openpgp.ForeignKey, root files.PlanRoot, encryption bool, leavesOut []LeftOut) error {
	if got := digestHex(fk.Certificate()); got != p.Adoption.CertificateSHA256 {
		return refused(ReasonPlanDiffers, "the certificate that the reader assembles from the exported file is not the one that the plan was made on: its SHA-256 differs from the plan's")
	}
	if diff, err := differs(p.Adoption, built.adoption); err != nil || len(diff) > 0 {
		return planDiffers(err, "the member adoption of the plan differs from the adoption that the exported file and the wanted files give now", diff)
	}
	if len(p.AdoptSignatures) != len(built.sigs) {
		return refused(ReasonPlanDiffers, "the plan lists %d signatures and the adoption that the exported file and the wanted files give now has %d", len(p.AdoptSignatures), len(built.sigs))
	}
	for i := range built.sigs {
		saved := p.AdoptSignatures[i]
		diff, err := differs(&saved, &built.sigs[i])
		if err != nil || len(diff) > 0 {
			return planDiffers(err, fmt.Sprintf("signature %d of the plan (%s of %s) differs from the one that the exported file and the wanted files give now", i+1, saved.Kind, saved.Subject), diff)
		}
	}
	if p.Plan == nil || p.Plan.Root == nil || *p.Plan.Root != root {
		return refused(ReasonPlanDiffers, "the member root of the plan is not the adopted key in a software key file that can be copied")
	}
	// leaves_out: the entry for the encryption of the root is rebuilt from the copy of the root file, and the whole
	// list is what the bundle says now (the delegations and the requests are the caller's to name).
	hasEncryption := slices.ContainsFunc(p.LeavesOut, func(l LeftOut) bool { return l.Object == p.RootName+"/"+leftOutEncryptionWord })
	if hasEncryption != encryption {
		return refused(ReasonPlanDiffers, "the entry of leaves_out for the encryption of the root is not what the copy of the root file says")
	}
	if !slices.Equal(p.LeavesOut, leavesOut) {
		return refused(ReasonPlanDiffers, "leaves_out of the plan is not what the bundle says now: the delegations, the encryption or the requests that an adoption leaves out differ")
	}
	return nil
}

// planDiffers is the refusal of a member that differs, naming the members of it that do, and never their values.
func planDiffers(err error, what string, members []string) error {
	if err != nil {
		return fmt.Errorf("the plan cannot be compared with the adoption that is built again, and nothing was written: %w", err)
	}
	return refused(ReasonPlanDiffers, "%s, in %s", what, strings.Join(members, ", "))
}

// differs compares two values in the canonical form that a plan is written in and returns the names of the
// members of the first level in which they differ, sorted: none when the canonical bytes are the same. A member
// that one value has and the other lacks differs.
func differs(saved, built any) ([]string, error) {
	a, err := canonjson.Marshal(saved)
	if err != nil {
		return nil, err
	}
	b, err := canonjson.Marshal(built)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(a, b) {
		return nil, nil
	}
	var ma, mb map[string]json.RawMessage
	if json.Unmarshal(a, &ma) != nil || json.Unmarshal(b, &mb) != nil {
		return []string{"the whole value"}, nil
	}
	var out []string
	for k, v := range ma {
		if w, ok := mb[k]; !ok || !bytes.Equal(v, w) {
			out = append(out, k)
		}
	}
	for k := range mb {
		if _, ok := ma[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	if len(out) == 0 {
		return []string{"the whole value"}, nil
	}
	return out, nil
}
