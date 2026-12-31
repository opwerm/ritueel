package history

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/wanted"
)

// This file judges a renewal of a personal bundle (docs/reference/ceremony-record.md, "A renewal"). A completed
// renewal is held to its plan, to its signatures and to the trust set before it in the chain of records: its trust set
// is that set with exactly the signatures that the plan names added. A renewal of a company's root is judged in
// companyrenewal.go.

// renewalNote is one completed renewal, and whether its set was held to it.
type renewalNote struct {
	folder, set string
	plan        *files.RenewalPlan
	root        files.PlanRoot
	// signatures are the digest and the kind of each signature of the record, sorted.
	signatures []string
	held       bool
}

// boundNote is one completed binding of a subkey for a delegation: the record before it, the name of the delegation and
// the serial of the card that holds the key. card is false for a key that is on no card, and serial is "" when the copy
// of the card file cannot be read.
type boundNote struct {
	prev, name, serial string
	card               bool
}

const (
	// The key flags of a binding (RFC 9580, section 5.2.3.29).
	flagsSign, flagsAuthenticate, flagsEncrypt = 0x02, 0x20, 0x0C
	// The signature types that a renewal is judged by (RFC 9580, section 5.2.1).
	typeCertification, typeLastCertification, typeBinding, typeDirect, typeSubkeyRevocation = 0x10, 0x13, 0x18, 0x1F, 0x28
)

func (ck *checker) renewalFinding(folder, why string) {
	ck.col.add(RecordInvalid, "history/"+folder+"/"+files.RecordFile, why)
}

// noteRenewal keeps a completed renewal until its set has its place in the chain, and what an earlier ceremony says of
// the subkeys that a renewal may sign again. A closing record of a stopped renewal lists files of a trust set only,
// because no key was born in it.
func (ck *checker) noteRenewal(folder string, rec *files.Record) error {
	if rec.Command == files.CommandClose {
		cp, err := ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
		if err != nil || cp.renewal == nil {
			return err
		}
		if slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return !strings.HasPrefix(a.Path, "trust/") }) {
			ck.renewalFinding(folder, "it closes a renewal, which makes no key, and lists a file that is not of a trust set")
		}
		return nil
	}
	changes, err := rec.Changes()
	if err != nil {
		return nil // the reader of the change says it
	}
	ck.noteCompanyUse(rec, changes)
	if !slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Change == files.ChangeRenew }) {
		return ck.noteBound(folder, rec, changes)
	}
	switch {
	case rec.Outcome != files.OutcomeCompleted:
		ck.renewalFinding(folder, "it is the record of a renewal that was not completed, which this version does not judge")
		return nil
	case companyCeremonyOfRecord(rec) != nil:
		return nil // its kind judges it in [checker.judgeCompany]
	case slices.ContainsFunc(rec.Artifacts, func(a files.FileRef) bool { return isRootList(a.Path) }):
		ck.renewalFinding(folder, "it lists a root list and does not renew it: a renewal of a company's root renews the root list too")
		return nil
	}
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		ck.renewalFinding(folder, "it is the record of a renewal, and "+why)
		return nil
	case p == nil:
		return nil // the finding of the listed plan says it
	}
	n := &renewalNote{folder: folder}
	if why, err = ck.renewalRecordDiffers(n, rec, p); err != nil {
		return err
	}
	if why != "" {
		ck.renewalFinding(folder, why)
		return nil
	}
	// A run on a standby's own card signs that key only, and its set is named by the published key: the root of the
	// record is not held to the name. [checker.renewalDiffers] holds which key may sign what.
	if w := ck.several[n.set]; w != nil && ownKeyOnly(n.plan, n.root.Label) {
		w.fingerprint = ""
	}
	ck.renewals = append(ck.renewals, n)
	return nil
}

// byKeyFile reports whether a key file signs a renewal of a key that is no test root: a test root may stand in files.
func byKeyFile(root files.PlanRoot) bool { return root.Store == files.StoreSoftware && !root.Test }

// ownKeyOnly reports whether a renewal signs the self-signatures of the key with the label and nothing else.
func ownKeyOnly(r *files.RenewalPlan, label string) bool {
	return !slices.ContainsFunc(r.Items, func(i files.RenewalItem) bool { return i.Object != "roots/"+label })
}

// renewalRecordDiffers holds the record of a renewal to its plan and to its journal of signatures, and fills the note.
// It returns what is wrong, or "".
func (ck *checker) renewalRecordDiffers(n *renewalNote, rec *files.Record, p *files.Plan) (string, error) {
	switch {
	case p.Renewal == nil:
		return "it is the record of a renewal, and its plan is not the plan of a renewal", nil
	case !reflect.DeepEqual(rec.Applied, p.Applies):
		return "what it applied is not what its plan applies", nil
	case rec.Root == nil || p.Root == nil || *rec.Root != *p.Root || rec.Root.OpenPGP == "":
		return "its root is not the key that its plan names", nil
	case p.LastRecordSHA256 != rec.PrevRecordSHA256:
		return "its plan was made against another end of the history", nil
	case p.TrustSequence == nil || rec.TrustSequence != *p.TrustSequence:
		return "its trust_sequence is not that of its plan", nil
	}
	n.plan, n.root = p.Renewal, *rec.Root
	if byKeyFile(n.root) {
		switch {
		case p.Touches != 0:
			return "its root is a key file, and a key file is asked for no touch", nil
		case slices.ContainsFunc(n.plan.Items, func(i files.RenewalItem) bool { return strings.HasPrefix(i.Object, "vouches/") }):
			return "its root is a key file, and a key file certifies no standby", nil
		}
	}
	for _, a := range rec.Artifacts {
		name, ok := trustSetOf(a.Path)
		if !ok || (n.set != "" && name != n.set) {
			return "a renewal lists the files of one trust set only: no root.json, no sealed file and no new key", nil
		}
		n.set = name
	}
	if n.set == "" {
		return "it lists no trust set", nil
	}
	for _, r := range rec.Requests {
		object := "delegations/" + r.DelegationName()
		if !slices.ContainsFunc(n.plan.Items, func(i files.RenewalItem) bool { return i.Object == object && i.Key == r.Key }) {
			return "it holds a request for a key that its plan does not renew", nil
		}
	}

	const journal = "its journal of signatures and its signatures do not hold the signatures of its plan, each once"
	if len(rec.Signatures) != len(p.Signatures) || rec.SignaturesSHA256 == "" {
		return journal, nil
	}
	data, st, err := ck.rd.read("history/" + n.folder + "/" + files.SignaturesFile)
	if err != nil || st.kind != standOK {
		return journal, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != len(rec.Signatures) {
		return journal, nil
	}
	for i, e := range rec.Signatures {
		m, _ := e.(map[string]any)
		entry := maps.Clone(m)
		delete(entry, "signature_sha256")
		kind, _ := m["kind"].(string)
		digest, _ := m["signature_sha256"].(string)
		l, lerr := files.ReadSignatureLine([]byte(lines[i]))
		if lerr != nil || !reflect.DeepEqual(any(entry), p.Signatures[i]) || !files.IsDigest(digest) ||
			l.N != int64(i)+1 || l.Kind != kind || l.SignatureSHA256 != digest || l.Key != n.root.OpenPGP {
			return journal, nil
		}
		n.signatures = append(n.signatures, digest+" "+kind)
	}
	slices.Sort(n.signatures)
	return "", nil
}

// noteBound notes, of a completed ceremony that is no renewal, the subkeys that it bound for a delegation with the card
// of each, and the encryption subkey that it made.
func (ck *checker) noteBound(folder string, rec *files.Record, changes []files.AppliedChange) error {
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return nil
	}
	for _, c := range changes {
		if c.Change != files.ChangeMakeEncryptionKey {
			continue
		}
		for _, a := range rec.Artifacts {
			if rest, ok := strings.CutPrefix(a.Path, "sealed/encryption/"); ok {
				fp, _, _ := strings.Cut(rest, "-")
				if ck.madeKeys == nil {
					ck.madeKeys = map[string]string{}
				}
				ck.madeKeys[fp] = c.Object
			}
		}
	}
	for _, r := range rec.Requests {
		b := boundNote{prev: rec.PrevRecordSHA256, name: r.DelegationName()}
		if r.Policy != nil && r.Policy.Delegation.Card != "" {
			b.card = true
			card := r.Policy.Delegation.Card
			path := wanted.CardsDir + "/" + card + ".yaml"
			if i := slices.IndexFunc(rec.Wanted, func(f files.FileRef) bool { return f.Path == path }); i >= 0 {
				data, st, err := ck.rd.read("history/" + folder + "/" + files.WantedDir + "/" + path)
				if err != nil {
					return err
				}
				if st.kind == standOK && files.Digest(data) == rec.Wanted[i].SHA256 {
					if parsed, perr := wanted.ParseCard(card, data); perr == nil {
						b.serial = parsed.SerialKey()
					}
				}
			}
		}
		if ck.boundKeys == nil {
			ck.boundKeys = map[string][]boundNote{}
		}
		ck.boundKeys[r.Key] = append(ck.boundKeys[r.Key], b)
	}
	return nil
}

// renewalSets are a trust set and the one before it in the chain of records.
type renewalSets struct {
	base, name     string
	place          int
	before, certs  map[string][]byte
	beforeV, vouch map[string]personalset.Vouch
}

// holdRenewals holds a trust set to each renewal that lists it.
func (ck *checker) holdRenewals(s renewalSets) error {
	for _, n := range ck.renewals {
		if n.set != s.name {
			continue
		}
		n.held = true
		why, err := ck.renewalDiffers(n, s)
		if err != nil {
			return err
		}
		if why != "" {
			ck.renewalFinding(n.folder, why)
		}
	}
	return nil
}

// unheldRenewals refuses a renewal whose set was never held to it: what it adds is not known.
func (ck *checker) unheldRenewals() {
	for _, n := range ck.renewals {
		if !n.held {
			ck.renewalFinding(n.folder, "the trust set that it lists is not judged as a set of the key with a place in the chain, so what it adds cannot be known")
		}
	}
}

// keyRevoked reports whether a certificate holds a revocation of its primary, or cannot be asked.
func keyRevoked(cert []byte) bool {
	held, err := openpgp.HoldsKeyRevocation(cert)
	return held || err != nil
}

// ownKey reads what the primary of a certificate signed, without the certifications of others.
func ownKey(cert []byte) (*openpgp.ForeignKey, error) {
	own, _, err := openpgp.SplitCertifications(cert)
	if err != nil {
		return nil, err
	}
	held, err := openpgp.ParseHeldDigest(files.Digest(own))
	if err != nil {
		return nil, err
	}
	return openpgp.ReadForeignCertificate(own, held)
}

// renewing is one renewal while its trust set is judged.
type renewing struct {
	ck          *checker
	n           *renewalNote
	s           renewalSets
	signer      string // the fingerprint of the key that signs
	published   string
	old, now    *openpgp.ForeignKey // the certificate of the signer, before and after
	added       map[string][]openpgp.PlacedSignature
	used        map[[sha256.Size]byte]string // the kind of each added signature that an item names, by its digest
	vouchesDone map[string]bool
}

// renewalDiffers says what is wrong with the trust set of a renewal, or "". An error is a read that failed.
func (ck *checker) renewalDiffers(n *renewalNote, s renewalSets) (string, error) {
	signer := n.root.OpenPGP
	k, known := ck.mainKey(n.root.Label)
	switch {
	case s.before == nil || n.plan.PreviousSet != "trust/"+s.base:
		return "previous_set is not the trust set before its own in the chain of records", nil
	case !slices.Equal(slices.Sorted(maps.Keys(s.before)), slices.Sorted(maps.Keys(s.certs))):
		return "its trust set does not hold the keys of the set before it", nil
	case !slices.Equal(slices.Sorted(maps.Keys(s.beforeV)), slices.Sorted(maps.Keys(s.vouch))):
		return "its trust set does not hold the vouch files of the set before it", nil
	case !known || k.Fingerprint != signer || s.before[signer] == nil:
		return "its root is not a key of the trust set before it", nil
	case keyRevoked(s.before[signer]) || keyRevoked(s.certs[signer]):
		return "its root is revoked, and a revoked key renews nothing", nil
	}
	r := &renewing{ck: ck, n: n, s: s, signer: signer, published: ck.setPublished[s.base],
		added: map[string][]openpgp.PlacedSignature{}, used: map[[sha256.Size]byte]string{}, vouchesDone: map[string]bool{}}
	if r.published == "" {
		r.published = signer // a set of one key
	}
	// the published key of a set is another than the adopted one only once it stands on a root card
	if byKeyFile(n.root) && (!k.Adopted || signer != r.published) {
		return "its root is a key file, which renews only a key that was brought along, with no published key on a card yet", nil
	}
	if !k.Adopted && signer != r.published && !ownKeyOnly(n.plan, n.root.Label) {
		return "a standby key renews its own self-signatures only", nil
	}
	var err error
	if r.old, err = ownKey(s.before[signer]); err != nil {
		return "the certificate of its root in the set before it cannot be read", nil
	}
	if r.now, err = ownKey(s.certs[signer]); err != nil {
		return "the certificate of its root cannot be read", nil
	}
	for fp := range s.certs {
		added, err := openpgp.AddedSignatures(s.before[fp], s.certs[fp])
		if err != nil {
			return "a certificate of its trust set differs from the one before by more than added signatures", nil
		}
		r.added[fp] = added
	}
	for _, item := range n.plan.Items {
		why, err := r.item(item)
		if why != "" || err != nil {
			return why, err
		}
	}
	for _, fp := range slices.Sorted(maps.Keys(r.added)) {
		for _, a := range r.added[fp] {
			if r.used[a.SHA256] == "" {
				if fp != signer {
					return "its trust set changes the certificate of another key than the ones that its plan renews", nil
				}
				return "its trust set holds a signature that no item of its plan names", nil
			}
		}
	}
	for name, v := range s.vouch {
		if !r.vouchesDone[name] && v.SHA256 != s.beforeV[name].SHA256 {
			return "its trust set changes a vouch file that its plan does not renew", nil
		}
	}
	var made []string
	for digest, kind := range r.used {
		made = append(made, hex.EncodeToString(digest[:])+" "+kind)
	}
	slices.Sort(made)
	if !slices.Equal(made, n.signatures) {
		return "the signatures that its trust set adds are not the signatures of the record", nil
	}
	return "", nil
}

// item holds one item of the plan to the two sets.
func (r *renewing) item(item files.RenewalItem) (string, error) {
	if label, ok := strings.CutPrefix(item.Object, "roots/"); ok {
		return r.self(item, label), nil
	}
	if file, ok := strings.CutPrefix(item.Object, "vouches/"); ok {
		return r.certification(item, file)
	}
	return r.subkey(item), nil
}

func renewTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// subkeyEverRevoked reports whether the subkey is revoked, or holds a revocation that a newer binding outranks.
func subkeyEverRevoked(s openpgp.ForeignSubkey) bool {
	return s.Revoked || s.UnreadableRevocations != 0 || slices.ContainsFunc(s.Signatures, func(g openpgp.ForeignSignature) bool {
		return g.Type == typeSubkeyRevocation && g.Status.Counts()
	})
}

// subkey holds the renewal of the binding of a subkey.
func (r *renewing) subkey(item files.RenewalItem) string {
	find := func(k *openpgp.ForeignKey) (openpgp.ForeignSubkey, bool) {
		i := slices.IndexFunc(k.Subkeys, func(s openpgp.ForeignSubkey) bool { return s.Fingerprint == item.Key && s.Bound })
		if i < 0 {
			return openpgp.ForeignSubkey{}, false
		}
		return k.Subkeys[i], true
	}
	old, ok1 := find(r.old)
	now, ok2 := find(r.now)
	switch {
	case !ok1 || !ok2:
		return "it renews a subkey that the certificate of its root does not hold bound"
	case subkeyEverRevoked(old) || subkeyEverRevoked(now):
		return "it renews a revoked subkey"
	}
	if name, ok := strings.CutPrefix(item.Object, "delegations/"); ok {
		if old.Flags != flagsSign && old.Flags != flagsAuthenticate {
			return "it renews as a delegation a subkey that does not sign or authenticate"
		}
		if why := r.delegation(name, item.Key); why != "" {
			return why
		}
	} else if object, made := r.ck.madeKeys[item.Key]; old.Flags&^flagsEncrypt != 0 || old.Flags == 0 || (made && object != item.Object) {
		return "it renews as an encryption key a subkey that is not that encryption key"
	}
	var of []openpgp.PlacedSignature
	for _, a := range r.added[r.signer] {
		if a.Subkey == item.Key {
			of = append(of, a)
		}
	}
	switch {
	case len(of) != 1 || of[0].Type != typeBinding || of[0].Issuer != r.signer:
		return "its trust set does not add exactly one binding for a subkey that its plan renews"
	case renewTime(old.Expires) != item.EndsBefore:
		return "ends_before is not the end of the subkey in the set before it"
	case renewTime(now.Expires) != item.Ends || !now.BoundAt.Equal(of[0].Created) || now.Flags != old.Flags:
		return "the new binding does not give the subkey the end of the plan with the same key flags"
	}
	r.used[of[0].SHA256] = files.KindSubkeyBinding
	return ""
}

// delegation holds that an earlier record bound the subkey for the delegation, and that no card that holds it was lost.
// A lost card is one with a revoked subkey in the set before. This must agree with lostCards of package personalstate,
// by which apply gives such a card nothing more: change both together.
//
// A revocation of a card needs no rule of its own: it revokes at least one subkey that a record bound on that card,
// its set is held to that, and no later set drops a revocation.
func (r *renewing) delegation(name, key string) string {
	earlier := func(prev string) bool {
		at, ok := r.ck.afterRecord(prev)
		return ok && at < r.s.place
	}
	lost := map[string]bool{}
	for _, fp := range slices.Sorted(maps.Keys(r.s.before)) {
		placed, err := openpgp.PlacedSignatures(r.s.before[fp])
		if err != nil {
			return "the certificate of the key " + fp + " in the set before it cannot be read"
		}
		for _, s := range placed {
			if s.Type != typeSubkeyRevocation {
				continue
			}
			for _, b := range r.ck.boundKeys[s.Subkey] {
				if b.serial != "" && earlier(b.prev) {
					lost[b.serial] = true
				}
			}
		}
	}
	found := false
	for _, b := range r.ck.boundKeys[key] {
		if b.name != name || !earlier(b.prev) {
			continue
		}
		found = true
		switch {
		case b.card && b.serial == "" && len(lost) > 0:
			return "which card holds a subkey that it renews cannot be read, and a card was lost"
		case lost[b.serial]:
			return "it renews a subkey of a lost card"
		}
	}
	if !found {
		return "no earlier record bound the subkey for the delegation that it renews"
	}
	return ""
}

// self holds the renewal of the self-signatures of the key that signs: every live user ID, and the direct-key signature
// when the key has one, is signed again with the new end, and says otherwise what it said.
func (r *renewing) self(item files.RenewalItem, label string) string {
	if label != r.n.root.Label || item.Key != r.signer {
		return "it renews the self-signatures of another key than its root"
	}
	old, now := r.old.SigningBasis(), r.now.SigningBasis()
	switch {
	case renewTime(old.ExpiryEarliest) != item.EndsBefore:
		return "ends_before is not the end of the key in the set before it"
	case renewTime(now.ExpiryEarliest) != item.Ends:
		return "the new self-signatures do not give the key the end of the plan"
	case len(old.UserIDs) != len(now.UserIDs):
		return "its trust set changes the user IDs of the key"
	}
	// shorter reports whether the end b is before the end a; no end is the latest one.
	shorter := func(a, b time.Time) bool { return !b.IsZero() && (a.IsZero() || b.Before(a)) }
	for i, u := range old.UserIDs {
		v := now.UserIDs[i]
		if u.Text != v.Text || u.Revoked != v.Revoked || u.IsPrimary != v.IsPrimary || u.KeyFlags != v.KeyFlags {
			return "the new self-signatures say otherwise of a user ID than the ones before"
		}
		if !u.Revoked && shorter(u.KeyExpires, v.KeyExpires) {
			return "the end of a user ID is shorter than before"
		}
	}
	if old.DirectHave && (old.DirectFlags != now.DirectFlags || shorter(old.DirectEnd, now.DirectEnd)) {
		return "the new direct-key signature says less than the one before"
	}
	signed := map[string]int{}
	direct := 0
	for _, a := range r.added[r.signer] {
		switch {
		case a.Subkey != "" || a.Issuer != r.signer:
			continue
		case a.UserID != "" && a.Type >= typeCertification && a.Type <= typeLastCertification:
			signed[a.UserID]++
		case a.UserID == "" && a.Type == typeDirect:
			direct++
		default:
			continue
		}
		r.used[a.SHA256] = files.KindPrimarySelfSignature
	}
	for _, u := range old.UserIDs {
		want := 1
		if u.Revoked {
			want = 0
		}
		if signed[u.Text] != want {
			return "its trust set does not add exactly one self-signature for each live user ID"
		}
	}
	if (direct == 1) != old.DirectHave || direct > 1 {
		return "its trust set does not add the direct-key signature that the key needs, and no other"
	}
	return ""
}

// certification holds the renewal of the certification of a standby key by the key that signs: the new certifications
// are in the certificate of the standby and in its vouch file.
func (r *renewing) certification(item files.RenewalItem, file string) (string, error) {
	i := slices.IndexFunc(r.ck.mainKeys, func(m personalset.MainKey) bool { return m.Fingerprint == item.Key })
	if i < 0 || r.s.before[item.Key] == nil || file != personalset.VouchName(r.ck.mainKeys[i].Label, r.n.root.Label) {
		return "it renews a certification of a key that is not in the trust set, or not the one of its root over that key", nil
	}
	switch {
	case r.ck.mainKeys[i].Adopted || item.Key == r.published || item.Key == r.signer:
		return "it renews a certification of a key that is not a standby", nil
	case keyRevoked(r.s.before[item.Key]) || keyRevoked(r.s.certs[item.Key]):
		return "it renews the certification of a revoked key", nil
	case r.s.beforeV[file].SHA256 == "":
		return "it renews a vouch file that the set before it does not hold", nil
	}
	key, err := ownKey(r.s.before[item.Key])
	if err != nil {
		return "the certificate of the standby cannot be read", nil
	}
	placed, err := openpgp.PlacedSignatures(r.s.before[item.Key])
	if err != nil {
		return "the certificate of the standby cannot be read", nil
	}
	live := map[string]bool{}
	for _, u := range key.SigningBasis().UserIDs {
		live[u.Text] = !u.Revoked
	}
	ours := func(s openpgp.PlacedSignature) bool {
		return s.UserID != "" && s.Type == typeCertification && s.Issuer == r.signer
	}
	certified := map[string]bool{}
	var end time.Time
	for _, s := range placed {
		if ours(s) && live[s.UserID] {
			certified[s.UserID] = true
			if s.Expires.After(end) {
				end = s.Expires
			}
		}
	}
	if len(certified) == 0 || renewTime(end) != item.EndsBefore {
		return "ends_before is not the end of the certification in the set before it", nil
	}
	signed := map[string]int{}
	var made [][sha256.Size]byte
	for _, a := range r.added[item.Key] {
		if !ours(a) {
			continue
		}
		if !certified[a.UserID] || renewTime(a.Expires) != item.Ends {
			return "a new certification is not of a certified user ID, or does not end as the plan says", nil
		}
		signed[a.UserID]++
		made = append(made, a.SHA256)
		r.used[a.SHA256] = files.KindOpenPGPVouch
	}
	for u := range certified {
		if signed[u] != 1 {
			return "its trust set does not add exactly one certification for each certified user ID of the standby", nil
		}
	}
	// The vouch file holds what it held and the new certifications.
	certifications := func(set string) ([][sha256.Size]byte, error) {
		data, st, err := r.ck.rd.read("trust/" + set + "/" + personalset.VouchesDir + "/" + file)
		if err != nil || st.kind != standOK {
			return nil, err
		}
		placed, perr := openpgp.PlacedSignatures(data)
		if perr != nil {
			return nil, nil //nolint:nilerr // no certification is read, so the comparison below refuses it
		}
		var out [][sha256.Size]byte
		for _, s := range placed {
			if ours(s) {
				out = append(out, s.SHA256)
			}
		}
		return out, nil
	}
	old, err := certifications(r.s.base)
	if err != nil {
		return "", err
	}
	now, err := certifications(r.s.name)
	if err != nil {
		return "", err
	}
	want := slices.Concat(old, made)
	byBytes := func(a, b [sha256.Size]byte) int { return slices.Compare(a[:], b[:]) }
	slices.SortFunc(want, byBytes)
	slices.SortFunc(now, byBytes)
	if !slices.Equal(want, now) {
		return "the vouch file of a renewed certification does not hold the certifications that it held and the new ones", nil
	}
	r.vouchesDone[file] = true
	return "", nil
}
