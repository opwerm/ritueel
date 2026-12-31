package openpgp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
)

// ErrMerge marks additions that cannot be put into a certificate: one that is absent from it (a user ID or a
// subkey that a signature is for), one that is there already (a new user ID, a packet, a duplicate), one made by
// another key or of a type that does not fit its place, a packet that the merge would drop, or a result that
// the reader does not write as it stands or that the library does not read as expected. Nothing is returned
// with it.
var ErrMerge = errors.New("openpgp: the additions cannot be merged into the certificate")

// ErrKeyRevocationNotMerged marks a key revocation among the additions. The revocations that an adoption makes
// ahead are stored apart from the certificate, never merged into it; a later ceremony that publishes one gets a
// function of its own. It is also an [ErrMerge].
var ErrKeyRevocationNotMerged error = &kindError{"openpgp: a key revocation is stored apart and is not merged into the certificate", ErrMerge}

// There is no merge of single additions of an adoption: [MergeAdoption] is bound to the plan that its additions
// were made from, so that nothing that no plan held can be put into a certificate. A new subkey is merged by
// [MergeBindings], which takes bindings and nothing else. A later ceremony that revokes a subkey or adds a user ID
// gets its own plan-bound merge in a later piece; [mergeInto] is what each of them uses.

// ErrExtensionOtherCertificate marks an extension that is merged into a certificate other than the one that its
// plan was made on: the SHA-256 of the certificate is not that of the key of the issuer that signed it. It is
// refused before the certificate is read. It is also an [ErrMerge].
var ErrExtensionOtherCertificate error = &kindError{"openpgp: the extension was made on another certificate than the one it is merged into", ErrMerge}

// checkBase refuses a certificate that is not the one that the extension was made on, before any other work.
func checkBase(ext *Extension, cert []byte) error {
	if ext == nil || ext.plan == nil {
		return fail(ErrParams, "there is no extension")
	}
	if sha256.Sum256(cert) != ext.base {
		return fmt.Errorf("%w: its SHA-256 is not that of the certificate of the key that signed the extension", ErrExtensionOtherCertificate)
	}
	return nil
}

// MergeAdoption merges the whole of an adoption, which [ExtendAdopted] returned, into the kept certificate that
// it was made for, and into no other: the SHA-256 of the certificate must be that of the key that the issuer was
// made from ([ErrExtensionOtherCertificate]), so that a user ID that the plan never saw cannot stay live
// unsigned. The certificate is read against the digest that the caller holds for it, as [ReadForeignCertificate]
// reads it (a digest from a record, never one made from the file); the result is a certificate that the same
// reader writes again byte for byte, and its SHA-256 is the one for the next record. It requires a one-to-one match with the plan that the
// extension was made from: every planned entry that is merged (all but the key revocations, which are stored
// apart) is present exactly once and in its place in the list, with an addition of the kind and subject that
// the plan says, and nothing else is present; for each addition the digest of what it signs is recomputed from
// its packet and the certificate, and must be the planned one; and after the merge the primary user ID, the set
// of live user IDs and the set of retired ones are those of the plan. A dropped retirement, a dropped new user
// ID or a signature of another plan or another key is refused with an [ErrMerge].
//
// The additions go to these places: the direct-key signature after the other signatures of the key; a signature
// on a user ID after the last signature of that user ID, found by its exact bytes; a new user ID with its
// signature after the last user ID and before the first subkey. Before it returns, it reads the result again,
// checks that every packet of the old certificate is still there, in order, and every added packet, and reads
// the result with go-crypto: one entity, the fingerprint, the user IDs (a retired one with its revocation), the
// subkeys and the end that the plan sets, for go-crypto and for the snapshot, whose sources must all agree.
func MergeAdoption(cert []byte, digest HeldDigest, ext *Extension) ([]byte, error) {
	if err := checkBase(ext, cert); err != nil {
		return nil, err
	}
	k, err := ReadForeignCertificate(cert, digest)
	if err != nil {
		return nil, err
	}
	return mergeAdoption(k, ext)
}

// MergeAdoptionExport is [MergeAdoption] for the first merge of an adoption, where no record holds a digest of
// the certificate yet: the base is the certificate that [ForeignKey.Certificate] of the export wrote, which the
// caller holds in memory, and the reader reads it against its own SHA-256, which is not a digest that anyone
// invented. The certificate must be that of the key that the issuer of the extension was made from.
func MergeAdoptionExport(k *ForeignKey, ext *Extension) ([]byte, error) {
	if k != nil {
		if err := checkBase(ext, k.cert); err != nil {
			return nil, err
		}
	}
	r, err := readExportCertificate(k)
	if err != nil {
		return nil, err
	}
	return mergeAdoption(r, ext)
}

// readExportCertificate reads the certificate that the export wrote, against its own SHA-256.
func readExportCertificate(k *ForeignKey) (*ForeignKey, error) {
	if k == nil || len(k.snap.packet) == 0 || len(k.cert) == 0 {
		return nil, fail(ErrParams, "there is no key: it is nil, or it was not made by ReadForeignKey or ReadForeignCertificate")
	}
	base := bytes.Clone(k.cert)
	return ReadForeignCertificate(base, HeldDigest{sum: sha256.Sum256(base)})
}

// mergeAdoption checks the extension against its plan and the certificate and merges it. The certificate is
// already known to be the one that the extension was made on.
func mergeAdoption(k *ForeignKey, ext *Extension) ([]byte, error) {
	if ext == nil || ext.plan == nil {
		return nil, fail(ErrParams, "there is no extension")
	}
	var steps []plannedSig
	for _, st := range ext.plan.steps {
		if st.Kind != PlannedKeyRevocation {
			steps = append(steps, st)
		}
	}
	if len(steps) != len(ext.additions) {
		return nil, fail(ErrMerge, "the extension has %d additions and its plan has %d entries to merge", len(ext.additions), len(steps))
	}
	live := map[string]bool{}
	for _, u := range k.snap.users {
		if !u.revoked {
			live[string(u.text)] = true
		}
	}
	retired := map[string]bool{}
	primary := ""
	for i, st := range steps {
		if err := matchAddition(&k.snap, ext.additions[i], st); err != nil {
			return nil, fail(ErrMerge, "addition %d: %v", i, err)
		}
		switch st.Kind {
		case PlannedUserIDRevocation:
			delete(live, st.Subject)
			retired[st.Subject] = true
		case PlannedSelfSignature:
			live[st.Subject] = true
			if st.Primary {
				primary = st.Subject
			}
		}
	}
	return mergeInto(k, ext.additions, func(rk *ForeignKey) error {
		bad := func(what string) error { return fail(ErrMerge, "the result is not what the plan says: %s", what) }
		got := map[string]bool{}
		for _, u := range rk.snap.users {
			if !u.revoked {
				got[string(u.text)] = true
			}
			if retired[string(u.text)] && !u.revoked {
				return bad("a retired user ID is not revoked")
			}
		}
		if len(got) != len(live) {
			return bad("the set of live user IDs")
		}
		for t := range live {
			if !got[t] {
				return bad("the set of live user IDs")
			}
		}
		// the user ID of a release key has no primary flag, and every other key has one user ID with it
		if i, ok := rk.snap.primaryUserID(); ok != (primary != "") || ok && string(rk.snap.users[i].text) != primary {
			return bad("the primary user ID")
		}
		return nil
	})
}

// matchAddition holds an addition to the planned entry that stands in its place: the kind and the subject, and
// the digest, recomputed from the packet of the signature and the certificate, which is the planned one.
func matchAddition(s *fkSnapshot, add Addition, st plannedSig) error {
	if isNil(add) {
		return errors.New("it is nil")
	}
	var text []byte
	var ok bool
	switch a := add.(type) {
	case *SelfCertification:
		text, ok = a.text, st.Kind == PlannedSelfSignature && !st.NewUserID
	case *NewUserID:
		text, ok = a.text, st.Kind == PlannedSelfSignature && st.NewUserID
	case *UserIDRevocation:
		text, ok = a.text, st.Kind == PlannedUserIDRevocation
	case *DirectKeyCertification:
		ok = st.Kind == PlannedDirectKey
	}
	if !ok || (st.Kind != PlannedDirectKey && string(text) != st.Subject) {
		return errors.New("it is not of the kind and subject that its place in the plan has")
	}
	data := [][]byte{hashPrefix(s.body)}
	if st.Kind != PlannedDirectKey {
		data = userIDData(s, text)
	}
	tag, _, body, rest, err := splitForeignPacket(add.Signature(), 1)
	if err != nil || tag != tagSignature || len(rest) != 0 {
		return errors.New("the signature is not one packet")
	}
	tbs, err := tbsOfPacket(data, body)
	if err != nil {
		return err
	}
	if sha256.Sum256(tbs) != st.TBSSHA256 || add.PlannedDigest() != st.TBSSHA256 {
		return errors.New("the digest of what it signs is not the planned one")
	}
	return nil
}

// certPacket is a packet of a certificate with its tag and body.
type certPacket struct {
	tag       byte
	raw, body []byte
}

func certPackets(cert []byte) ([]certPacket, error) {
	var out []certPacket
	for rest := cert; len(rest) > 0; {
		tag, raw, body, after, err := splitForeignPacket(rest, len(out)+1)
		if err != nil {
			return nil, err
		}
		out = append(out, certPacket{tag, raw, body})
		rest = after
	}
	return out, nil
}

// insertion is what goes in at one place, with the order of the merge: by place, then signatures of what is
// there already, then a new user ID (whose packet would take the signatures that follow it), then a new
// subkey, then the order given.
type insertion struct {
	pos, prio, seq int
	packets        [][]byte
}

// runEnd is the place after the signatures that follow the component at place i.
func runEnd(pkts []certPacket, i int) int {
	i++
	for i < len(pkts) && pkts[i].tag == tagSignature {
		i++
	}
	return i
}

func mergeInto(k *ForeignKey, adds []Addition, extra func(*ForeignKey) error) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fail(ErrMerge, "the merge could not be made")
		}
	}()
	res, plans, pkts, err := placeAdditions(k, adds)
	if err != nil {
		return nil, err
	}
	rk, err := readForeignCertificate(res, HeldDigest{sum: sha256.Sum256(res)})
	if err != nil {
		return nil, fmt.Errorf("%w: the result is not a certificate that the reader writes: %w", ErrMerge, err)
	}
	if err := checkMergeResult(k, rk, pkts, plans, res); err != nil {
		return nil, err
	}
	if extra != nil {
		if err := extra(rk); err != nil {
			return nil, err
		}
	}
	return bytes.Clone(res), nil
}

// placeAdditions puts the additions into the packets of the certificate of k at their places and returns the bytes that result, the placements of the
// additions in the order given, and the packets of the certificate. Nothing of the result is judged: an addition that is nil, is a key revocation, holds
// a packet that the certificate has already or is given twice, is not by the primary key or has no place, is refused, and so is a result that is longer
// than [MaxForeignKeyBytes].
//
// The places are fixed, so that the same inputs give the same bytes: a signature on a user ID that the certificate has goes after the last signature of
// that user ID; the direct-key signature after the other signatures of the key; a new user ID with its signature before the first subkey packet, or at the
// end when there is none, after the new user IDs that were given before it; a new subkey with its binding at the end; and the additions at one place in the
// order given.
func placeAdditions(k *ForeignKey, adds []Addition) (res []byte, plans []placement, pkts []certPacket, err error) {
	if len(adds) == 0 {
		return nil, nil, nil, fail(ErrParams, "there is nothing to merge")
	}
	pkts, err = certPackets(k.cert)
	if err != nil {
		return nil, nil, nil, err
	}
	seen := make(map[string]bool, len(pkts))
	for _, p := range pkts {
		seen[string(p.raw)] = true
	}
	var ins []insertion
	for n, a := range adds {
		if isNil(a) {
			return nil, nil, nil, fail(ErrParams, "addition %d is nil", n)
		}
		pl := a.place()
		if pl.kind == placeKeyRevocation {
			return nil, nil, nil, fmt.Errorf("%w: addition %d", ErrKeyRevocationNotMerged, n)
		}
		if len(pl.packets) == 0 {
			return nil, nil, nil, fail(ErrMerge, "addition %d holds no packet", n)
		}
		for _, pk := range pl.packets {
			if seen[string(pk)] {
				return nil, nil, nil, fail(ErrMerge, "a packet of addition %d is in the certificate already or is given twice", n)
			}
			seen[string(pk)] = true
		}
		if err := checkAdditionSignature(pl, k.snap.fp); err != nil {
			return nil, nil, nil, fail(ErrMerge, "addition %d: %v", n, err)
		}
		pos, prio, err := placeOf(pkts, pl)
		if err != nil {
			return nil, nil, nil, fail(ErrMerge, "addition %d: %v", n, err)
		}
		ins = append(ins, insertion{pos: pos, prio: prio, seq: n, packets: pl.packets})
		plans = append(plans, pl)
	}
	slices.SortFunc(ins, func(a, b insertion) int {
		return cmpInts(a.pos, b.pos, a.prio, b.prio, a.seq, b.seq)
	})
	next := 0
	for i := 0; i <= len(pkts); i++ {
		for ; next < len(ins) && ins[next].pos == i; next++ {
			for _, pk := range ins[next].packets {
				res = append(res, pk...)
			}
		}
		if i < len(pkts) {
			res = append(res, pkts[i].raw...)
		}
	}
	if len(res) > MaxForeignKeyBytes {
		return nil, nil, nil, fail(ErrMerge, "the result is longer than MaxForeignKeyBytes (%d bytes)", MaxForeignKeyBytes)
	}
	return res, plans, pkts, nil
}

// cmpInts compares pairs of ints in order.
func cmpInts(v ...int) int {
	for i := 0; i+1 < len(v); i += 2 {
		if c := v[i] - v[i+1]; c != 0 {
			return c
		}
	}
	return 0
}

// placeOf finds the place of an addition in the packets of the certificate, with its priority among the
// additions of one place. A target that is not there, and a new user ID or a new subkey that is, are refused.
func placeOf(pkts []certPacket, pl placement) (pos, prio int, err error) {
	find := func(match func(certPacket) bool) (int, bool) {
		for i, p := range pkts {
			if match(p) {
				return i, true
			}
		}
		return 0, false
	}
	switch pl.kind {
	case placeDirectKey:
		return runEnd(pkts, 0), 1, nil
	case placeUserID:
		i, ok := find(func(p certPacket) bool { return p.tag == tagUserID && bytes.Equal(p.body, pl.target) })
		if !ok {
			return 0, 0, errors.New("the user ID that the signature is for is not in the certificate")
		}
		return runEnd(pkts, i), 1, nil
	case placeNewUserID:
		if _, ok := find(func(p certPacket) bool { return p.tag == tagUserID && bytes.Equal(p.body, pl.target) }); ok {
			return 0, 0, errors.New("the new user ID is in the certificate already")
		}
		i, ok := find(func(p certPacket) bool { return p.tag == tagSubkey })
		if !ok {
			i = len(pkts)
		}
		return i, 2, nil
	case placeSubkey:
		i, ok := find(func(p certPacket) bool {
			fp, err := foreignFingerprint(p.body)
			return p.tag == tagSubkey && err == nil && bytes.Equal(fp, pl.target)
		})
		if !ok {
			return 0, 0, errors.New("the subkey that the signature is for is not in the certificate")
		}
		return runEnd(pkts, i), 1, nil
	case placeNewSubkey:
		if _, ok := find(func(p certPacket) bool {
			fp, err := foreignFingerprint(p.body)
			return p.tag == tagSubkey && err == nil && bytes.Equal(fp, pl.target)
		}); ok {
			return 0, 0, errors.New("the new subkey is in the certificate already")
		}
		return len(pkts), 3, nil
	}
	return 0, 0, errors.New("the addition is of no known kind")
}

// checkAdditionSignature holds the signature packet of an addition (the last of its packets) to its place:
// one version 4 signature of the type that its kind has, made by the primary of the certificate by its issuer
// fingerprint in the hashed area and its key ID in the unhashed area.
func checkAdditionSignature(pl placement, fp []byte) error {
	tag, _, body, rest, err := splitForeignPacket(pl.packets[len(pl.packets)-1], 1)
	if err != nil || tag != tagSignature || len(rest) != 0 {
		return errors.New("the signature is not one packet")
	}
	a, err := splitSig(body)
	if err != nil || a.sigType != pl.typ {
		return errors.New("the signature is not of the type that its place has")
	}
	got, ok := find(a.hashed, spIssuerFingerprint)
	id, ok2 := find(a.unhashed, spIssuerKeyID)
	if !ok || !ok2 || !bytes.Equal(got, append([]byte{4}, fp...)) || !bytes.Equal(id, fp[12:]) {
		return errors.New("the signature is not by the primary key of the certificate")
	}
	return nil
}

// checkMergeResult is the check of the merged certificate rk (the reader's own reading of res) against the old
// certificate and the additions, and the second reading of it by go-crypto.
func checkMergeResult(k, rk *ForeignKey, old []certPacket, plans []placement, res []byte) error {
	bad := func(what string) error { return fail(ErrMerge, "the result is not as expected: %s", what) }
	// the result adds to the certificate and takes nothing from it
	if err := CertExtends(k.cert, res); err != nil {
		return err
	}
	// every old packet is there in order and every added packet is there
	extra := map[string]int{}
	for _, pl := range plans {
		for _, p := range pl.packets {
			extra[string(p)]++
		}
	}
	got, err := certPackets(res)
	if err != nil {
		return bad("it does not split")
	}
	var rest [][]byte
	for _, p := range got {
		if extra[string(p.raw)] > 0 {
			extra[string(p.raw)]--
			continue
		}
		rest = append(rest, p.raw)
	}
	for _, n := range extra {
		if n != 0 {
			return bad("an added packet is missing")
		}
	}
	if len(rest) != len(old) {
		return bad("a packet of the old certificate is missing")
	}
	for i, p := range old {
		if !bytes.Equal(rest[i], p.raw) {
			return bad("the packets of the old certificate are not all there in their order")
		}
	}
	// the user IDs, the subkeys, the revocations and the end, by the snapshot and by go-crypto
	if !bytes.Equal(rk.snap.fp, k.snap.fp) {
		return bad("the fingerprint")
	}
	wantUsers := map[string]bool{}
	for _, u := range k.snap.users {
		wantUsers[string(u.text)] = true
	}
	wantSubs := make([][]byte, 0, len(k.snap.subkeys)+len(plans))
	for _, s := range k.snap.subkeys {
		wantSubs = append(wantSubs, s.fp)
	}
	var ends []uint32
	retired, revokedSubs := map[string]bool{}, map[string]bool{}
	for _, pl := range plans {
		switch {
		case pl.kind == placeNewUserID:
			wantUsers[string(pl.target)] = true
		case pl.kind == placeUserID && pl.typ == sigCertRevocation:
			retired[string(pl.target)] = true
		case pl.kind == placeSubkey && pl.typ == sigSubkeyRevoke:
			revokedSubs[string(pl.target)] = true
		case pl.kind == placeNewSubkey:
			wantSubs = append(wantSubs, pl.target)
		}
		if pl.life > 0 {
			ends = append(ends, pl.life)
		}
	}
	slices.SortFunc(wantSubs, bytes.Compare) // the order of the subkeys in a snapshot
	if len(rk.snap.users) != len(wantUsers) || rk.snap.revoked != k.snap.revoked || len(rk.snap.subkeys) != len(wantSubs) {
		return bad("the number of user IDs or subkeys, or the revocation of the key")
	}
	for _, u := range rk.snap.users {
		if !wantUsers[string(u.text)] || (retired[string(u.text)] && !u.revoked) {
			return bad("a user ID that is not expected, or a retired one that is not revoked")
		}
	}
	for i, s := range rk.snap.subkeys {
		if !bytes.Equal(s.fp, wantSubs[i]) || (revokedSubs[string(s.fp)] && !s.revoked) {
			return bad("a subkey that is not expected, or a revoked one that is not")
		}
	}
	var end time.Time
	if len(ends) > 0 {
		if slices.Max(ends) != slices.Min(ends) {
			return bad("the additions do not set one end of the key")
		}
		end = k.snap.created.Add(time.Duration(ends[0]) * time.Second)
		if e := rk.snap.expiry(); !e.any || !e.agree || !e.earliest.Equal(end) {
			return bad("the sources of the end of the key do not all say the end that the additions set")
		}
	}
	return checkMergeLibrary(k.snap.fp, res, wantUsers, retired, wantSubs, end)
}

// checkMergeLibrary reads the result with go-crypto: one entity with the fingerprint, the expected user IDs
// (each retired one with a revocation), the expected subkeys by their fingerprints, and the expected end if there is one.
func checkMergeLibrary(fp, res []byte, users, retired map[string]bool, subs [][]byte, end time.Time) error {
	bad := func(what string) error {
		return fail(ErrMerge, "go-crypto does not read the result as expected: %s", what)
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(res))
	if err != nil || len(ents) != 1 {
		return bad("it is not one key")
	}
	e := ents[0]
	if !bytes.Equal(e.PrimaryKey.Fingerprint, fp) || len(e.Identities) != len(users) || len(e.Subkeys) != len(subs) {
		return bad("the fingerprint, the user IDs or the subkeys")
	}
	for text := range users {
		id, ok := e.Identities[text]
		if !ok || (retired[text] && len(id.Revocations) == 0) {
			return bad("a user ID is missing, or a retired one has no revocation")
		}
	}
	have := map[string]bool{}
	for _, s := range e.Subkeys {
		have[string(s.PublicKey.Fingerprint)] = true
	}
	for _, s := range subs {
		if !have[string(s)] {
			return bad("a subkey")
		}
	}
	if !end.IsZero() {
		sig, _ := e.PrimarySelfSignature()
		if sig == nil || sig.KeyLifetimeSecs == nil || !e.PrimaryKey.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs)*time.Second).Equal(end) {
			return bad("the end of the key")
		}
	}
	return nil
}
