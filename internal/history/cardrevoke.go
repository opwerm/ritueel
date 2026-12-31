package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// This file holds a completed revocation of a card, and the change of day-to-day keys that the person named, to the
// certificates: what the trust set adds to the set before is exactly the subkeys and the revocations that its plan names.
// The digests of the revocations are those of the journal and of the record, and that of the packets of an added subkey is
// in the plan. A record with revoke-subkey whose plan has neither card_revocation nor subkey_changes is read as before: it
// is not held here. A record with add-subkey always is.

// cardRevokeNote is one completed revocation of subkeys.
type cardRevokeNote struct {
	folder string
	set    string // the name of the trust set that the record lists
	plan   *files.SubkeyRevocations
	// recorded and journaled are the digests of the signatures, in the order of the plan.
	recorded, journaled []string
	held                bool
}

func (ck *checker) cardRevokeFinding(folder, why string) {
	ck.col.add(RecordInvalid, "history/"+folder+"/"+files.RecordFile, why)
}

// noteCardRevocation reads the plan and the journal of a completed ceremony that revoked subkeys.
func (ck *checker) noteCardRevocation(folder string, rec *files.Record) error {
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return nil
	}
	changes, err := rec.Changes()
	holds := func(word string) bool {
		return slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Change == word })
	}
	adds := holds(files.ChangeAddSubkey)
	if err != nil || !adds && !holds(files.ChangeRevokeSubkey) {
		return nil
	}
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "" && adds:
		ck.cardRevokeFinding(folder, "it adds subkeys, and "+why)
		return nil
	case why != "":
		ck.cardRevokeFinding(folder, "it revokes subkeys, and "+why)
		return nil
	case (p == nil || p.ChangesSubkeys() == nil) && adds:
		ck.cardRevokeFinding(folder, "it adds subkeys, and its plan names none")
		return nil
	case p == nil || p.ChangesSubkeys() == nil:
		return nil
	}
	n := &cardRevokeNote{folder: folder, plan: p.ChangesSubkeys()}
	for _, a := range rec.Artifacts {
		if name, ok := trustSetOf(a.Path); ok {
			n.set = name
		}
	}
	// The set is listed under the published key of the set, and the record of a revocation by the adopted key has that
	// key as its root: the set is judged by the published key that the plan names.
	if w := ck.several[n.set]; w != nil && w.fingerprint == n.plan.Fingerprint {
		w.fingerprint = n.plan.Published
	}
	for _, s := range rec.Signatures {
		m, _ := s.(map[string]any)
		sum, _ := m["signature_sha256"].(string)
		n.recorded = append(n.recorded, sum)
	}
	journal, st, err := ck.rd.read("history/" + folder + "/" + files.SignaturesFile)
	if err != nil {
		return err
	}
	if st.kind == standOK {
		for _, raw := range bytes.Split(bytes.TrimSuffix(journal, []byte("\n")), []byte("\n")) {
			if l, err := files.ReadSignatureLine(raw); err == nil && l.Kind == files.KindSubkeyRevocation && l.Key == n.plan.Fingerprint {
				n.journaled = append(n.journaled, l.SignatureSHA256)
			}
		}
	}
	switch {
	case !slices.Equal(changes, n.plan.Changes()) && len(n.plan.Added) > 0:
		ck.cardRevokeFinding(folder, "what it applied is not one add-subkey or revoke-subkey for each subkey of its plan")
	case !slices.Equal(changes, n.plan.Changes()):
		ck.cardRevokeFinding(folder, "what it applied is not one revoke-subkey for each subkey of its plan")
	case rec.SignaturesSHA256 == "" || len(n.journaled) != len(n.plan.Subkeys) || !slices.Equal(n.recorded, n.journaled):
		ck.cardRevokeFinding(folder, "its journal of signatures and its signatures do not hold one revocation for each subkey of its plan")
	default:
		ck.cardRevokes = append(ck.cardRevokes, n)
	}
	return nil
}

// holdCardRevocations holds the set name, with the certificates certs and the vouch files of it, to each revocation of
// a card that wrote it. before and beforeVouches are of the set before it in the chain of records.
func (ck *checker) holdCardRevocations(name string, before, certs map[string][]byte, beforeVouches, vouches map[string]personalset.Vouch) {
	for _, n := range ck.cardRevokes {
		if n.set != name {
			continue
		}
		n.held = true
		if why := cardRevocationDiffers(n, before, certs, beforeVouches, vouches); why != "" {
			ck.cardRevokeFinding(n.folder, why)
		}
	}
}

// cardRevocationDiffers says how the set differs from what the plan of the revocation says, or "".
func cardRevocationDiffers(n *cardRevokeNote, before, certs map[string][]byte, beforeVouches, vouches map[string]personalset.Vouch) string {
	p := n.plan
	old := before[p.Fingerprint]
	switch {
	case old == nil || certs[p.Fingerprint] == nil || len(certs) != len(before):
		return "its trust set does not hold the keys of the set before it"
	case files.Digest(old) != p.CertificateSHA256:
		return "its plan was made against another certificate than the one of the set before it"
	}
	for _, fp := range slices.Sorted(maps.Keys(before)) {
		if fp != p.Fingerprint && !bytes.Equal(before[fp], certs[fp]) {
			return "its trust set changes the certificate of another key than the one that revokes"
		}
	}
	sameVouch := func(a, b personalset.Vouch) bool { return a.SHA256 == b.SHA256 }
	if !maps.EqualFunc(beforeVouches, vouches, sameVouch) {
		return "its trust set changes the files of the certifications between the keys"
	}
	now := certs[p.Fingerprint]
	old, why := withAdded(old, now, p.Added)
	switch {
	case why != "":
		return why
	case len(p.Subkeys) == 0 && bytes.Equal(old, now):
		return ""
	case len(p.Subkeys) == 0:
		return "its trust set changes more than the subkeys that its plan adds"
	}
	added, err := openpgp.AddedSubkeyRevocations(old, now)
	if err != nil {
		return "its trust set changes more than revocations of subkeys: " + err.Error()
	}
	if len(added) != len(p.Subkeys) {
		return "its trust set does not revoke exactly the subkeys that its plan names"
	}
	for i, s := range p.Subkeys {
		reason := openpgp.Compromised
		if s.Reason == files.CardReasonSuperseded {
			reason = openpgp.Superseded
		}
		j := slices.IndexFunc(added, func(a openpgp.AddedSubkeyRevocation) bool { return strings.EqualFold(a.Subkey, s.Fingerprint) })
		switch {
		case j < 0:
			return "its trust set does not revoke the subkey " + s.Fingerprint + " that its plan names"
		case added[j].Reason != reason.Code:
			return "the revocation of the subkey " + s.Fingerprint + " has another reason than its plan says"
		case hex.EncodeToString(added[j].SHA256[:]) != n.recorded[i]:
			return "the revocation of the subkey " + s.Fingerprint + " is not the signature that the journal and the record list"
		}
	}
	return ""
}

// withAdded is the certificate old with the subkeys that the plan adds, taken from the certificate now by the digests of
// the plan. The certificate that results is read again, so each signature on them is verified. Else it says why not.
func withAdded(old, now []byte, added []files.SubkeyAdded) (cert []byte, why string) {
	if len(added) == 0 {
		return old, ""
	}
	found := make([]openpgp.FoundSubkey, len(added))
	for i, a := range added {
		var digest [sha256.Size]byte
		if _, err := hex.Decode(digest[:], []byte(a.PacketsSHA256)); err != nil {
			return nil, "its plan has no digest of the subkey " + a.Fingerprint
		}
		var ok bool
		if found[i], ok = openpgp.FoundSubkeyIn(now, a.Fingerprint, digest); !ok {
			return nil, "its trust set does not hold the subkey " + a.Fingerprint + " with the bytes that its plan adds"
		}
	}
	cert, err := openpgp.MergeFoundSubkeys(old, found...)
	if err != nil {
		return nil, "the subkeys that its plan adds do not go into the certificate of the set before it: " + err.Error()
	}
	return cert, ""
}

// unheldCardRevocations refuses a record of the revocation of a card whose set was never held to it.
func (ck *checker) unheldCardRevocations() {
	for _, n := range ck.cardRevokes {
		if !n.held {
			ck.cardRevokeFinding(n.folder, "the trust set that it lists is not judged as a set with a place in the chain, so what it adds cannot be known")
		}
	}
}
