package severaltest

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// RevocationFile is the revocation file of the key with the label for the reason, as its birth makes it, or for A its
// adoption: one for each key and reason.
func (b *Bundle) RevocationFile(label string, reason openpgp.Reason) *openpgp.KeyRevocationFile {
	b.t.Helper()
	k := b.keys[label]
	if r := k.atBirth[reason.Text]; r != nil {
		return r
	}
	// dated at the birth, as a revocation that was made ahead is
	created, at := Adopted.Add(-time.Hour), Born // the creation time of every key of the bundle
	if label == "A" {
		at = Adopted
	}
	var pkt []byte
	if k.foreign {
		pkt = b.foreignRevocation(k, at, reason)
	} else {
		made, err := openpgp.RevocationSignature(rand.Reader, openpgp.PrimaryParams{Key: k.signer, CreationTime: created, CeremonyTime: at}, reason)
		pkt = must(b, made, err)
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.RevocationArmourType, nil)
	w = must(b, w, err)
	n, err := w.Write(pkt)
	must(b, n, err)
	must(b, 0, w.Close())
	armoured := append(buf.Bytes(), '\n')
	r, err := openpgp.ReadKeyRevocation(armoured)
	r = must(b, r, err)
	if k.atBirth == nil {
		k.atBirth, k.armoured = map[string]*openpgp.KeyRevocationFile{}, map[string][]byte{}
	}
	k.atBirth[reason.Text], k.armoured[reason.Text] = r, armoured
	return r
}

// foreignRevocation is the revocation packet of a key of [Bundle.Take], made as an adoption makes it.
func (b *Bundle) foreignRevocation(k *mainKey, at time.Time, reason openpgp.Reason) []byte {
	b.t.Helper()
	key := b.read(k.own)
	issuer, err := openpgp.NewAdoptedIssuer(key, k.signer)
	issuer = must(b, issuer, err)
	plan, err := openpgp.PlanKeyRevocation(key, at, reason)
	plan = must(b, plan, err)
	r, err := openpgp.RevokeAdoptedKey(rand.Reader, issuer, plan)
	return must(b, r, err).Signature()
}

// RevocationArmour is the content of the file of [Bundle.RevocationFile].
func (b *Bundle) RevocationArmour(label string, reason openpgp.Reason) []byte {
	b.t.Helper()
	b.RevocationFile(label, reason)
	return bytes.Clone(b.keys[label].armoured[reason.Text])
}

// RevocationPacket is the bare packet of the file of [Bundle.RevocationFile], as a key store keeps it.
func (b *Bundle) RevocationPacket(label string, reason openpgp.Reason) []byte {
	b.t.Helper()
	block, err := armor.Decode(bytes.NewReader(b.RevocationArmour(label, reason)))
	block = must(b, block, err)
	pkt, err := io.ReadAll(block.Body)
	return must(b, pkt, err)
}

// RevokeKey writes the record of revoke of the key with the label, with the reason, and its trust set. While B is
// revoked and the standby C is not, the sets from then on are those of C, and else those of B.
func (b *Bundle) RevokeKey(label string, reason openpgp.Reason) {
	b.t.Helper()
	b.RevokeRecord(label, reason, nil)
}

// RevokeRecord is [Bundle.RevokeKey] with a record that edit changed first: what a forger writes. edit may be nil.
func (b *Bundle) RevokeRecord(label string, reason openpgp.Reason, edit func(*files.Record)) {
	b.t.Helper()
	r := b.RevocationFile(label, reason)
	b.keys[label].revocation = r
	b.publish()
	b.revoke(label, reason.Text, r.SHA256(), b.newestSet, edit)
}

// ApplyNothing writes a completed ceremony whose trust set holds the keys as they are: one more completed apply.
func (b *Bundle) ApplyNothing() {
	b.t.Helper()
	b.apply("identity", "openpgp/A", nil, nil)
}

// AddSubkey puts one new signing subkey into the certificate of the key with the label, without a ceremony: the next
// one writes it.
func (b *Bundle) AddSubkey(label string, at time.Time) {
	b.t.Helper()
	b.keys[label].own, _ = b.bound(label, "sign", at)
}

// SetRevocation puts the revocation of the key with the label into its certificate, without a ceremony: every later one
// writes it, with no record of revoke.
func (b *Bundle) SetRevocation(label string, reason openpgp.Reason) {
	b.t.Helper()
	b.keys[label].revocation = b.RevocationFile(label, reason)
	b.publish()
}

// RemakeRevocation forgets the revocation file of the key for the reason, so that the next one is signed anew: a
// revocation that verifies and is not the one of the birth.
func (b *Bundle) RemakeRevocation(label string, reason openpgp.Reason) {
	delete(b.keys[label].atBirth, reason.Text)
}

// Unrevoke writes a ceremony whose trust set no longer holds the revocation of the born key with the label. The set is
// whole and named by its published key; only the sets before it show the revocation. No version of ritueel writes such
// a record: it takes the word of a revocation of subkeys, which the state reads as a set that adds no key.
func (b *Bundle) Unrevoke(label string) {
	b.t.Helper()
	b.keys[label].revocation = nil
	b.publish()
	b.apply(files.ChangeRevokeSubkey, "openpgp/"+label, nil, nil)
}

// publish works out the published key: one that a new pair replaces is followed by that pair, a revoked one by the
// standby that it certified, else by the one that certified a standby of its own.
func (b *Bundle) publish() {
	p := "B"
	for {
		if l := b.pairOf(p); l != "" {
			p = l
			continue
		}
		if b.keys[p].revocation == nil {
			break
		}
		next := ""
		for _, l := range b.labels {
			if b.vouchedBy[l] == p && b.keys[l].revocation == nil {
				next = l
			}
		}
		for _, l := range b.labels {
			if next == "" && b.vouchedBy[l] == p && slices.ContainsFunc(b.labels, func(o string) bool { return b.vouchedBy[o] == l }) {
				next = l
			}
		}
		if next == "" {
			break
		}
		p = next
	}
	b.published = p
}

// setName is the name of the trust set of the keys as they are now, with the number of the set that is written.
func (b *Bundle) setName(root string) string {
	return "trust/" + personalset.SetName(b.sequence, files.Digest(b.full(root)))
}

// revokeRoot is the root that a record of revoke of the key with the label names: the published key, and A when A is the only key.
func (b *Bundle) revokeRoot(label string) *files.PlanRoot {
	if !b.born && label == "A" {
		return &files.PlanRoot{Label: "A", Store: files.StoreSoftware, OpenPGP: b.Fingerprint("A"), Copyable: true}
	}
	return &files.PlanRoot{Label: b.published, Store: files.StorePIV, OpenPGP: b.Fingerprint(b.published)}
}

// revoke writes the folder of a revoke: its trust set, its transcript and its record, with no plan and no attempt.
func (b *Bundle) revoke(label, reason, digest, base string, edit func(*files.Record)) {
	b.t.Helper()
	b.made++
	b.sequence++
	folder := fmt.Sprintf("2026%04dT100000Z-revoke", b.made)
	artifacts := map[string][]byte{}
	root := b.revokeRoot(label)
	set := b.setName(root.Label)
	for _, l := range b.labels {
		cert := b.full(l)
		armoured, err := openpgp.ArmourPublicKey(cert)
		artifacts[set+"/"+b.Fingerprint(l)+".pgp"] = cert
		artifacts[set+"/"+b.Fingerprint(l)+".asc"] = must(b, armoured, err)
	}
	for name, data := range b.vouches {
		artifacts[set+"/"+personalset.VouchesDir+"/"+name] = data
	}
	var listed []files.FileRef
	for _, p := range slices.Sorted(maps.Keys(artifacts)) {
		listed = append(listed, files.FileRef{Path: p, SHA256: files.Digest(artifacts[p])})
		b.put(p, artifacts[p])
	}
	slices.SortFunc(listed, func(x, y files.FileRef) int { return strings.Compare(x.Path, y.Path) })
	transcript := []byte(fmt.Sprintf("ceremony %d\n", b.made))
	record := files.Record{Version: 1, Command: files.CommandRevoke, Outcome: files.OutcomeCompleted, Ceremony: folder,
		PrevRecordSHA256: b.end, TranscriptSHA256: files.Digest(transcript), TrustSequence: b.sequence, Artifacts: listed,
		Applied: []any{map[string]any{"change": files.ChangeRevokeMainKey, "object": "openpgp/" + label}},
		Root:    root,
		Revokes: &files.RevokedKey{Label: label, Fingerprint: b.Fingerprint(label), Reason: reason, RevocationSHA256: digest, BaseSet: base, TrustSet: set},
	}
	if edit != nil {
		edit(&record)
	}
	recordBytes, err := record.Canonical()
	recordBytes = must(b, recordBytes, err)
	b.put("history/"+folder+"/"+files.TranscriptFile, transcript)
	b.put("history/"+folder+"/"+files.RecordFile, recordBytes)
	b.end, b.newestSet = files.Digest(recordBytes), set
}
