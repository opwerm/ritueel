package history

import (
	"bytes"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalset"
)

// labelledSigners checks a completed ceremony of several keys: its record has no root, and each signature names its
// key by a label. The plan of the ceremony names the same keys, each is a main key that the bundle made or adopted
// ([checker.noteMainKeys] has read those of this ceremony), and each line of its journal of signatures is by the
// key that the plan names there.
func (ck *checker) labelledSigners(folder string, rec *files.Record) error {
	if !judgeSeveralKeys || rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted || rec.Root != nil || len(rec.Signatures) == 0 {
		return nil
	}
	dir := "history/" + folder + "/"
	bad := func(format string, args ...any) {
		ck.col.add(RecordInvalid, dir+files.RecordFile, fmt.Sprintf(format, args...))
	}
	data, st, err := ck.rd.read(dir + files.PlanFile)
	if err != nil {
		return err
	}
	if st.kind != standOK || files.Digest(data) != rec.PlanSHA256 {
		return nil // the finding of the listed file says it
	}
	plan, perr := files.ReadPlan(data)
	switch {
	case perr != nil:
		bad("its plan cannot be read: %s", perr)
		return nil
	case len(plan.Signatures) != len(rec.Signatures):
		bad("it holds %d signatures and its plan names %d", len(rec.Signatures), len(plan.Signatures))
		return nil
	}
	// keys are the fingerprints of the keys that the plan names, in the order of its signatures; "" for a label of
	// no key of the bundle.
	keys := make([]string, len(plan.Signatures))
	unknown := map[string]bool{}
	for i, e := range rec.Signatures {
		label, _ := files.SignerLabel(e)
		if planned, ok := files.SignerLabel(plan.Signatures[i]); !ok || planned != label {
			bad("signature %d names the key %s, and its plan does not name that key there", i+1, label)
			return nil
		}
		k := slices.IndexFunc(ck.mainKeys, func(m personalset.MainKey) bool { return m.Label == label })
		if k >= 0 {
			keys[i] = ck.mainKeys[k].Fingerprint
		} else if !unknown[label] {
			unknown[label] = true
			bad("signature %d is by the key %s, which the bundle did not make or adopt", i+1, label)
		}
	}
	if rec.SignaturesSHA256 == "" {
		bad("it names no digest of its journal of signatures")
		return nil
	}
	journal, st, err := ck.rd.read(dir + files.SignaturesFile)
	if err != nil {
		return err
	}
	if st.kind != standOK || files.Digest(journal) != rec.SignaturesSHA256 {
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
		switch {
		case lerr != nil:
			bad("line %d of its journal of signatures cannot be read: %s", i+1, lerr)
		case l.N != int64(i)+1:
			bad("line %d of its journal of signatures has another number", i+1)
		case keys[i] != "" && l.Key != keys[i]:
			bad("line %d of its journal of signatures is by the key %s, and the plan does not name that key there", i+1, l.Key)
		}
	}
	return nil
}
