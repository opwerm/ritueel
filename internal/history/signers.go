package history

import (
	"bytes"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// A ceremony of several keys of a root has no one root: its plan names the key of each signature by a label. The
// plan says which ceremony is one. Its keys are judged after the walk of the chain, because a key must be made or
// adopted by the ceremony itself or by one that is before it in the chain of prev_record_sha256.

// signerRecord is a completed apply whose signatures are judged after the chain: what its record and its plan say of
// them, kept from the one read of each.
type signerRecord struct {
	at                 int   // the index of the record in checker.recs
	rooted             bool  // the record names a root
	signatures, wanted []any // the signatures of the record and of its plan
	journal            string
}

// maxSignerPlanBytes is the most bytes of the plans whose signatures a run keeps until the chain is known: 16 MiB.
// Only a plan that names its keys by label counts. A run that meets more stops with [ErrTooMuch].
const maxSignerPlanBytes = 16 << 20

// keepSigners keeps the signatures of a completed apply whose plan or record names keys by label. The plan is the one
// held by the reader, so it is not read again.
func (ck *checker) keepSigners(rec *files.Record) error {
	dir := "history/" + ck.recs[len(ck.recs)-1].folder + "/"
	planData, st, err := ck.rd.read(dir + files.PlanFile)
	if err != nil {
		return err
	}
	if st.kind != standOK || files.Digest(planData) != rec.PlanSHA256 {
		return nil // the finding of the listed file says it
	}
	plan, perr := files.ReadPlan(planData)
	if perr != nil {
		ck.col.add(RecordInvalid, dir+files.RecordFile, fmt.Sprintf("its plan cannot be read: %s", perr))
		return nil
	}
	byLabel := rec.Root == nil && slices.ContainsFunc(rec.Signatures, func(e any) bool {
		_, ok := files.SignerLabel(e)
		return ok
	})
	// The reader of a plan holds a plan with no root to a label on each signature.
	if (plan.Root != nil || len(plan.Signatures) == 0) && !byLabel {
		return nil
	}
	ck.signerBytes += len(planData)
	if ck.signerBytes > maxSignerPlanBytes {
		return fmt.Errorf("%w: more than %d bytes of plans name their keys by label", ErrTooMuch, maxSignerPlanBytes)
	}
	ck.signerRecords = append(ck.signerRecords, signerRecord{at: len(ck.recs) - 1, rooted: rec.Root != nil,
		signatures: rec.Signatures, wanted: plan.Signatures, journal: rec.SignaturesSHA256})
	return nil
}

// noteSigners keeps the ceremony for [checker.labelledSigners], and notes the keys that it made or adopted: those of
// its root.json files that [checker.noteMainKeys] took.
func (ck *checker) noteSigners(rec *files.Record) error {
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return nil
	}
	at := len(ck.recs) - 1
	if err := ck.keepSigners(rec); err != nil {
		return err
	}
	for _, a := range rec.Artifacts {
		label, ok := rootJSONLabel(a.Path)
		if !ok {
			continue
		}
		data, st, err := ck.rd.read(a.Path)
		if err != nil {
			return err
		}
		if st.kind != standOK || files.Digest(data) != a.SHA256 {
			continue
		}
		r, rerr := files.ReadRootJSON(data)
		if rerr != nil || (!r.Adopted && !r.Born()) || files.CheckBornArtifacts(r, rec.Artifacts) != nil {
			continue
		}
		if m, ok := ck.mainKey(label); !ok || m.Fingerprint != r.OpenPGPFingerprint {
			continue
		}
		if ck.makers == nil {
			ck.makers = map[string]map[string]bool{}
		}
		if ck.makers[label] == nil {
			ck.makers[label] = map[string]bool{}
		}
		ck.makers[label][ck.recs[at].digest] = true
	}
	return nil
}

func (ck *checker) mainKey(label string) (personalset.MainKey, bool) {
	i := slices.IndexFunc(ck.mainKeys, func(m personalset.MainKey) bool { return m.Label == label })
	if i < 0 {
		return personalset.MainKey{}, false
	}
	return ck.mainKeys[i], true
}

// madeBy reports whether the key of the label was made or adopted by the record at from or by a record before it in
// the chain. memo keeps the answer of each record that was passed, so that the records are passed once.
func (ck *checker) madeBy(label string, from int, memo map[string]bool) bool {
	var passed []string
	made := false
	for r := ck.recs[from]; len(passed) <= len(ck.recs); {
		if known, ok := memo[label+r.digest]; ok {
			made = known
			break
		}
		passed = append(passed, label+r.digest)
		if ck.makers[label][r.digest] {
			made = true
			break
		}
		i, ok := ck.byDigest[r.prev]
		if !r.hasPrev || !ok {
			break
		}
		r = ck.recs[i]
	}
	for _, k := range passed {
		memo[k] = made
	}
	return made
}

// labelledSigners judges each ceremony whose plan or record names keys by label.
func (ck *checker) labelledSigners() error {
	memo := map[string]bool{}
	for _, s := range ck.signerRecords {
		if err := ck.ctx.Err(); err != nil {
			return err
		}
		if err := ck.signersOf(s, memo); err != nil {
			return err
		}
	}
	return nil
}

// signersOf checks one ceremony: the record has no root, its signatures are those of the plan, each once, each key
// is made or adopted by then, and each line of the journal of signatures is the signature of the record at its place.
func (ck *checker) signersOf(s signerRecord, memo map[string]bool) error {
	info := ck.recs[s.at]
	dir := "history/" + info.folder + "/"
	bad := func(format string, args ...any) {
		ck.col.add(RecordInvalid, dir+files.RecordFile, fmt.Sprintf(format, args...))
	}
	if s.rooted {
		bad("it names a root, and its plan names the keys by label")
		return nil
	}
	if len(s.signatures) != len(s.wanted) {
		bad("it holds %d signatures and its plan names %d", len(s.signatures), len(s.wanted))
		return nil
	}
	// digests and keys are of each signature of the record; a key is "" for a label of no key of the bundle.
	digests, keys := make([]string, len(s.signatures)), make([]string, len(s.signatures))
	seen, unknown := map[string]bool{}, map[string]bool{}
	for i, e := range s.signatures {
		m, _ := e.(map[string]any)
		entry := maps.Clone(m)
		delete(entry, "signature_sha256")
		if n, _ := entry["n"].(int64); n != int64(i)+1 || !reflect.DeepEqual(any(entry), s.wanted[i]) {
			bad("signature %d is not the signature %d of its plan", i+1, i+1)
			return nil
		}
		d, _ := m["signature_sha256"].(string)
		if !files.IsDigest(d) || seen[d] {
			bad("signature %d has no digest of its own", i+1)
			return nil
		}
		seen[d], digests[i] = true, d
		label, _ := files.SignerLabel(e)
		kind, _ := m["kind"].(string)
		if key, ok := ck.signerKey(label, kind); ok && ck.madeBy(label, s.at, memo) {
			keys[i] = key
		} else if !unknown[label] {
			unknown[label] = true
			bad("signature %d is by the key %s, which was not made or adopted by this ceremony or one before it", i+1, label)
		}
	}
	if s.journal == "" {
		bad("it names no digest of its journal of signatures")
		return nil
	}
	journal, st, err := ck.rd.read(dir + files.SignaturesFile)
	if err != nil {
		return err
	}
	if st.kind != standOK || files.Digest(journal) != s.journal {
		return nil // the finding of the listed file says it
	}
	whole, ok := bytes.CutSuffix(journal, []byte("\n"))
	lines := bytes.Split(whole, []byte("\n"))
	if !ok || len(lines) != len(keys) {
		bad("its journal of signatures does not hold one line for each of the %d signatures", len(keys))
		return nil
	}
	for i, raw := range lines {
		l, lerr := files.ReadSignatureLine(raw)
		m, _ := s.signatures[i].(map[string]any)
		kind, _ := m["kind"].(string)
		switch {
		case lerr != nil:
			bad("line %d of its journal of signatures cannot be read: %s", i+1, lerr)
		case l.N != int64(i)+1:
			bad("line %d of its journal of signatures has another number", i+1)
		case l.Kind != kind:
			bad("line %d of its journal of signatures has another kind than the record", i+1)
		case l.SignatureSHA256 != digests[i]:
			bad("line %d of its journal of signatures has another digest than the record", i+1)
		case keys[i] != "" && l.Key != keys[i]:
			bad("line %d of its journal of signatures is by the key %s, and the plan does not name that key there", i+1, l.Key)
		}
	}
	return nil
}
