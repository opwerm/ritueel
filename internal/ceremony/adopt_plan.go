package ceremony

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// MakeAdoptionPlan builds the plan of an adoption from a Found that [Find] made with the change adopt and the
// bytes of the exported key file, as [MakePlan] builds the plan of the first apply of a test root. It reads the
// clock once, which is the ceremony time of every signature, in whole seconds, UTC; reads the wanted files again
// from the bytes of the Found with their own readers; reads the exported file for its public facts, which opens
// no secret and asks for no passphrase; judges the key against the wanted files ([adoptionOf] lists the
// refusals, each with a reason code, before anything is written); lists every signature with the digest of the
// bytes it will sign; writes the plan in the canonical form and reads it back with [ReadPlanOut], which is the
// reader that a run uses. The plan holds public facts only. Nothing of the exported file is in it but its
// SHA-256: neither its path nor its name is known here. It writes nothing. The caller clears the bytes of the
// file after the call. No plan is returned with an error.
func MakeAdoptionPlan(f *Found, export []byte, env Env) (*PlanOut, error) {
	if !f.Adopts() {
		return nil, errors.New("there is no adoption to plan, so there is no plan")
	}
	w, err := adoptWantedOf(f)
	if err != nil {
		return nil, err
	}
	if len(export) == 0 {
		return nil, &UsageError{Msg: "the exported key file is empty"}
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	fk, err := readExport(export)
	if err != nil {
		return nil, err
	}
	defer fk.Wipe()
	a, sigs, err := adoptionOf(w, fk, files.Digest(export), t)
	if err != nil {
		return nil, err
	}
	doc := &adoptPlanDoc{
		Version:       files.FormatVersion,
		Ceremony:      ceremonyName(t),
		Command:       files.CommandApply,
		MadeAt:        timeText(t),
		Ritueel:       &program,
		CeremonyTime:  timeText(t),
		Applies:       slices.Clone(f.Applies),
		LeavesOut:     slices.Clone(f.LeavesOut),
		Root:          &files.PlanRoot{Label: a.Label, Store: storeSoftware, OpenPGP: a.Fingerprint, Test: w.Test, Copyable: true},
		Adoption:      a,
		Signatures:    sigs,
		TrustSequence: firstTrustSequence,
	}
	if f.State != nil {
		// the plan is made against the end of the chain: none for a bundle with no record, a closing record for one in which an attempt was closed
		doc.LastRecordSHA256 = f.State.End
	}
	for _, wf := range f.Wanted {
		doc.Wanted = append(doc.Wanted, files.FileRef{Path: wf.Path, SHA256: files.Digest(wf.Data)})
	}
	slices.SortFunc(doc.Wanted, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	b, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	return ReadPlanOut(b)
}

// adoptWantedOf reads the wanted files that the plan uses again from the bytes of the Found, with their own
// readers, and judges the Found against them: the one change is the adoption of the one key of the root file, the
// wanted files are exactly ritueel.yaml, the root file and, when the bundle has it, want/openpgp.yaml, and every
// one of them is read from the bytes that the plan will list.
func adoptWantedOf(f *Found) (adoptWanted, error) {
	bad := func(format string, args ...any) (adoptWanted, error) {
		return adoptWanted{}, fmt.Errorf("the wanted files of the plan are not those that Find read: "+format+", so no plan is made", args...)
	}
	if f.Settings == nil || !f.Settings.Valid() || !f.Settings.Personal || f.Settings.Person == nil || !f.Root.Valid() {
		return bad("they were not read by their readers")
	}
	var out adoptWanted
	var haveSettings, haveRoot, haveUsers bool
	for _, wf := range f.Wanted {
		switch {
		case wf.Path == wanted.SettingsPath && !haveSettings:
			s, err := wanted.ParseSettings(wf.Path, wf.Data)
			if err != nil || !s.Personal || s.Person == nil || !bytes.Equal(wf.Data, f.Settings.File.Data) {
				return bad("ritueel.yaml is not the file that was read")
			}
			out.Person, haveSettings = *s.Person, true
		case wf.Path == f.Root.File.Path && !haveRoot:
			r, err := wanted.ParseRoot(f.Root.Name, wf.Data)
			if err != nil || r.Kind != wanted.RootOpenPGP || !bytes.Equal(wf.Data, f.Root.File.Data) {
				return bad("the root file is not the file that was read")
			}
			keys := r.Keys()
			if len(keys) != 1 || keys[0].Role != wanted.RoleAdopted {
				return bad("the root file does not list one adopted key")
			}
			out.Key, out.Reasons, out.Root, out.Test, haveRoot = keys[0], r.RevocationReasons(), wf.Path, r.Test, true
		case wf.Path == wanted.UserIDsPath && !haveUsers:
			u, err := wanted.ParseUserIDs(wf.Data)
			if err != nil {
				return bad("want/openpgp.yaml is not read by its reader")
			}
			out.Users, haveUsers = u.Entries(), true
		default:
			return bad("a file is listed that an adoption does not use, or twice")
		}
	}
	if !haveSettings || !haveRoot {
		return bad("ritueel.yaml or the root file is missing")
	}
	if len(f.Applies) != 1 || f.Applies[0] != (Change{Change: changeAdopt, Object: f.Root.Name + "/" + out.Key.Label}) {
		return bad("the change is not the adoption of the key of the root file")
	}
	return out, nil
}

// readAdoptionDoc is the reading of the plan of an adoption by [ReadPlanOut]: the strict reading into the typed
// value, the rules of the shape, and the value written again.
func readAdoptionDoc(own []byte) (*PlanOut, []byte, error) {
	var doc adoptPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, err
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// Adopts reports whether the plan is the plan of an adoption: it holds the member adoption.
func (p *PlanOut) Adopts() bool { return p != nil && p.Adoption != nil }
