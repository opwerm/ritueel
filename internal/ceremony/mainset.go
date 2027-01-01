package ceremony

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/trustset"
)

// This file makes the next trust set of a person with several main keys from the present one, after a change of the
// certificate of one key: new subkeys of the published key, revocations of subkeys of the published or the adopted
// key, or the revocation of a key that its birth or its adoption made. A set that holds the adopted key alone gets the last of
// them too. It reads no file and no clock and asks no card. Only the two files of the changed key change: each other file
// of the set, the vouch files too, is the file of the present set.

// ErrMainSet marks a next trust set that is not made.
var ErrMainSet = errors.New("ceremony: the next trust set is not made")

// MainSetIn is the present trust set and what changes in the certificate of one of its keys. The present set is the
// newest one of the chain of records, with the digests of the record that lists it.
type MainSetIn struct {
	// Dir is the folder of the present set, trust/<n>-<8>, and Sequence its trust number.
	Dir      string
	Sequence int64
	// Files are the files of the present set, by the path inside the folder, and Listed the digest of each, by the
	// same path, as the record that lists the set says it.
	Files  map[string][]byte
	Listed map[string]string
	// Keys are the main keys that the records of the bundle made or adopted.
	Keys []personalset.MainKey
	// Published is the fingerprint of the published key.
	Published string
	// Next is the trust number of the new set, and Closed the highest trust number of a set that a closing record
	// lists, 0 when there is none.
	Next, Closed int64
	// Change is what the certificate of one key gets.
	Change MainKeyChange
}

// MainKeyChange is what one ceremony adds to the certificate of one key: bindings, revocations of subkeys or the
// revocation of the key, and only one of the three.
type MainKeyChange struct {
	// Key is the fingerprint of the key whose certificate changes: "" or that of the published key, or for
	// revocations of subkeys that of the adopted key or of the key that a new pair replaces. For the revocation of a key it is named: a born key or the adopted one.
	Key string
	// Revocation is the revocation of the key that was made at its birth or its adoption, Reason the one that is asked for, and
	// RevocationSHA256 the digest that revocations of its root.json holds for that reason.
	Revocation       *openpgp.KeyRevocationFile
	Reason           openpgp.Reason
	RevocationSHA256 string
	// Bindings are new subkeys of the published key, in the order that the certificate gets them: to sign or to
	// authenticate, from [openpgp.BindAdoptedSubkey], and to encrypt, from [openpgp.BindAdoptedEncryptionSubkey].
	Bindings []*openpgp.AdoptedBinding
	// Extension is the extension of the published key that comes with Bindings, because a new subkey would outlive the
	// key: from [openpgp.ExtendAdoptedEach], of the certificate without the certifications of other keys. Nil for none.
	Extension *openpgp.Extension
	// Revocations are revocations of subkeys of the key, from [openpgp.RevokeAdoptedSubkey].
	Revocations []*openpgp.SubkeyRevocation
	// Found are subkeys that the key bound before and that its certificate lacks, from [openpgp.ServedKey.Found]. They
	// go in before Revocations, so one of them may be revoked in the same change.
	Found []openpgp.FoundSubkey
}

// MainSet is the next trust set.
type MainSet struct {
	// Dir is the folder of the set, and CertificateSHA256 the digest of the certificate of the published key, which
	// is the one of the present set when the adopted key changes. Published is the fingerprint of that key in the new
	// set: another one than before when the standby takes over.
	Dir               string
	CertificateSHA256 string
	Published         string
	// Files are all the files of the set, in path order. Each path begins with Dir.
	Files []MainSetFile
}

// MainSetFile is one file of a trust set, by its path in the bundle.
type MainSetFile struct {
	Path, SHA256 string
	Data         []byte
}

func noMainSet(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMainSet}, args...)...)
}

// NextMainSet makes the next trust set. The present set is judged first, by [personalset.JudgeSeveral], and must hold
// every main key. The bindings must be of the published key, verify with it, and bring keys that no certificate of the
// set holds. The revocations must be of subkeys of the changed key that are not revoked yet, verify with it and name
// each subkey once. A standby key gets no subkey and no revocation of one.
//
// The revocation of a key is of a key that is not revoked, holds compromised or superseded as asked, has the digest of
// the birth or the adoption and verifies with that key. The set is then named after the published key that
// [personalset.JudgeSeveral] derives from it. The new set is judged in the same way before it is returned. It
// returns no set with an error, and it changes nothing of in. It refuses more than the history check does.
//
// The caller gives the newest set of the chain of records, with the digests of its record. Nothing here can tell an
// older set from the newest one. So the caller judges the planned bundle with the history check before it writes.
//
// Next is the number that a plan of a change takes (personalstate.Facts.NextSequence): one more than the higher of
// Sequence and Closed. Any other number is refused.
func NextMainSet(in MainSetIn) (*MainSet, error) {
	packets := make([][]byte, len(in.Change.Bindings))
	for i, b := range in.Change.Bindings {
		if packets[i] = b.Packets(); packets[i] == nil {
			return nil, noMainSet("binding %d is empty", i)
		}
	}
	return nextMainSet(in, packets)
}

// nextMainSet is [NextMainSet] with the packets of the bindings, and it holds them to its own checks.
func nextMainSet(in MainSetIn, bindings [][]byte) (*MainSet, error) {
	if len(in.Keys) == 1 && in.Keys[0].Adopted {
		return nextOnlySet(in, bindings)
	}
	present := map[string][]byte{}
	for name, data := range in.Files {
		present[name] = bytes.Clone(data)
	}
	judged, err := judgeMainSet(in.Dir, present, in.Sequence, in.Listed, in.Keys)
	if err != nil {
		return nil, noMainSet("the present set does not pass the rules of a set with several keys: %w", err)
	}
	if in.Published != judged.Published {
		return nil, noMainSet("the key that changes is not the published key of the set")
	}
	if want := max(in.Sequence, in.Closed) + 1; in.Next != want {
		return nil, noMainSet("the trust number of the new set is %d, and the next one is %d", in.Next, want)
	}
	changed, cert, err := changeCertificate(in, judged, bindings)
	if err != nil {
		return nil, err
	}

	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		return nil, noMainSet("the armoured form of the certificate was not made: %w", err)
	}
	if err := armourReadsBack(armoured, cert); err != nil {
		return nil, noMainSet("%w", err)
	}
	next := maps.Clone(present)
	next[changed+personalset.CertificateExt] = cert
	next[changed+personalset.ArmouredExt] = armoured
	if _, ok := next[personalset.KeyringFile]; ok {
		if next[personalset.KeyringFile], err = keyringOf(next, in.Keys); err != nil {
			return nil, err
		}
	}
	listed := map[string]string{}
	for name, data := range next {
		listed[name] = digestHex(data)
	}
	// The folder is named by the certificate of the published key, whichever key changed.
	holder := in.Published
	if in.Change.Revocation != nil {
		certs := map[string][]byte{}
		for _, k := range in.Keys {
			certs[k.Fingerprint] = next[k.Fingerprint+personalset.CertificateExt]
		}
		var vouches []string
		for name := range next {
			if v, ok := strings.CutPrefix(name, personalset.VouchesDir+"/"); ok {
				vouches = append(vouches, v)
			}
		}
		if holder, err = personalset.PublishedOf(certs, vouches, in.Keys); err != nil {
			return nil, noMainSet("the new set has no published key: %w", err)
		}
	}
	published := listed[holder+personalset.CertificateExt]
	name, err := trustset.SetName(in.Next, published)
	if err != nil {
		return nil, noMainSet("the set has no name that a trust set can have: %w", err)
	}
	out := &MainSet{Dir: trustDir + "/" + name, CertificateSHA256: published, Published: holder}
	if _, err := judgeMainSet(out.Dir, next, in.Next, listed, in.Keys); err != nil {
		return nil, noMainSet("the new set does not pass the rules of a set with several keys: %w", err)
	}
	if err := mainSetKeeps(changed, present, next); err != nil {
		return nil, err
	}
	for _, file := range slices.Sorted(maps.Keys(next)) {
		out.Files = append(out.Files, MainSetFile{Path: out.Dir + "/" + file, SHA256: listed[file], Data: next[file]})
	}
	return out, nil
}

// keyringOf is the keyring file of the set of a key for software: the certificates of its keys as their primaries signed them, in the order of the
// labels, with their subkeys and without the certifications of other keys (record 0009, rule 21).
func keyringOf(set map[string][]byte, keys []personalset.MainKey) ([]byte, error) {
	sorted := slices.Clone(keys)
	slices.SortFunc(sorted, func(a, b personalset.MainKey) int { return strings.Compare(a.Label, b.Label) })
	var out []byte
	for _, k := range sorted {
		own, _, err := openpgp.SplitCertifications(set[k.Fingerprint+personalset.CertificateExt])
		if err != nil {
			return nil, noMainSet("the keyring file was not made: %w", err)
		}
		out = append(out, own...)
	}
	return out, nil
}

// changeCertificate gives the fingerprint of the key that the change is for, and its new certificate.
func changeCertificate(in MainSetIn, judged *personalset.Several, bindings [][]byte) (string, []byte, error) {
	revocations := in.Change.Revocations
	key := in.Change.Key
	if key == "" {
		key = judged.Published
	}
	adopted := slices.ContainsFunc(in.Keys, func(k personalset.MainKey) bool { return k.Adopted && k.Fingerprint == key })
	if in.Change.Extension != nil && (len(bindings) == 0 || key != judged.Published) {
		return "", nil, noMainSet("the published key is extended only together with new subkeys of it")
	}
	if in.Change.Revocation != nil {
		cert, err := revokedCertificate(in, judged.Certificates, bindings)
		return key, cert, err
	}
	switch {
	case key != judged.Published && !adopted && !replacedNotEnded(judged, key):
		return "", nil, noMainSet("the key that changes is neither the published key nor the adopted one, nor one that a new pair replaces")
	case len(bindings) > 0 && len(revocations) > 0:
		return "", nil, noMainSet("one change is bindings or revocations, not both")
	case len(bindings) > 0 && len(in.Change.Found) > 0:
		return "", nil, noMainSet("one change is new bindings or found subkeys, not both")
	case len(bindings) > 0 && key != judged.Published:
		return "", nil, noMainSet("only the published key binds new subkeys")
	case len(in.Change.Found) > 0:
		cert, err := addFound(judged.Certificates, key, in.Change.Found)
		if err != nil || len(revocations) == 0 {
			return key, cert, err
		}
		if cert, err = openpgp.MergeSubkeyRevocations(cert, revocations...); err != nil {
			return "", nil, noMainSet("the revocations are not added: %w", err)
		}
		return key, cert, nil
	case len(revocations) == 0:
		old := judged.Certificates[key]
		if ext := in.Change.Extension; ext != nil {
			// the new self-signatures go in first, each after the older ones of its user ID
			var err error
			if old, err = openpgp.MergeRenewal(old, ext); err != nil {
				return "", nil, noMainSet("the extension is not added: %w", err)
			}
		}
		cert, err := addBindings(old, judged.Certificates, key, bindings)
		return key, cert, err
	}
	cert, err := openpgp.MergeSubkeyRevocations(judged.Certificates[key], revocations...)
	if err != nil {
		return "", nil, noMainSet("the revocations are not added: %w", err)
	}
	return key, cert, nil
}

// replacedNotEnded reports whether the key was the published one of the set before a new pair replaced it, and is not revoked (record 0035).
func replacedNotEnded(judged *personalset.Several, key string) bool {
	if !slices.Contains(judged.Former, key) {
		return false
	}
	own, _, err := openpgp.SplitCertifications(judged.Certificates[key])
	if err != nil {
		return false
	}
	held, err := openpgp.ParseHeldDigest(digestHex(own))
	if err != nil {
		return false
	}
	k, err := openpgp.ReadForeignCertificate(own, held)
	return err == nil && !k.Primary.Revoked
}

// revokedCertificate is the certificate of the key that the change names, with the revocation of the change. certs are the
// certificates of the present set, by fingerprint.
func revokedCertificate(in MainSetIn, certs map[string][]byte, bindings [][]byte) ([]byte, error) {
	c := in.Change
	switch {
	case !slices.ContainsFunc(in.Keys, func(k personalset.MainKey) bool { return k.Fingerprint == c.Key }):
		return nil, noMainSet("the key that is revoked is not a main key of the set")
	case len(bindings) > 0 || len(c.Revocations) > 0 || len(c.Found) > 0:
		return nil, noMainSet("the revocation of a key is a change of its own")
	case c.Reason != openpgp.Compromised && c.Reason != openpgp.Superseded:
		return nil, noMainSet("a main key is revoked as compromised or superseded")
	case c.Revocation.SHA256() != c.RevocationSHA256:
		return nil, noMainSet("the revocation is not the one that was made at the birth or the adoption of the key: its digest differs")
	}
	cert, err := openpgp.MergeKeyRevocation(certs[c.Key], c.Revocation, c.Reason)
	if err != nil {
		return nil, noMainSet("the revocation is not added: %w", err)
	}
	return cert, nil
}

// nextOnlySet is [nextMainSet] for a bundle that holds the adopted key and no other: its set is the two files of that key, and the one
// change made here is the revocation of the key.
func nextOnlySet(in MainSetIn, bindings [][]byte) (*MainSet, error) {
	fp := in.Keys[0].Fingerprint
	pgp, asc := fp+personalset.CertificateExt, fp+personalset.ArmouredExt
	cert := bytes.Clone(in.Files[pgp])
	if err := judgeOnlySet(in.Dir, in.Files, in.Sequence, in.Listed[pgp]); err != nil {
		return nil, noMainSet("the present set does not pass the rules of a set with one key: %w", err)
	}
	switch want := max(in.Sequence, in.Closed) + 1; {
	case in.Published != fp:
		return nil, noMainSet("the key that changes is not the key of the set")
	case in.Next != want:
		return nil, noMainSet("the trust number of the new set is %d, and the next one is %d", in.Next, want)
	case in.Change.Revocation == nil:
		return nil, noMainSet("a set with one key gets a revocation of the key and no other change here")
	}
	cert, err := revokedCertificate(in, map[string][]byte{fp: cert}, bindings)
	if err != nil {
		return nil, err
	}
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		return nil, noMainSet("the armoured form of the certificate was not made: %w", err)
	}
	digest := digestHex(cert)
	name, err := trustset.SetName(in.Next, digest)
	if err != nil {
		return nil, noMainSet("the set has no name that a trust set can have: %w", err)
	}
	out := &MainSet{Dir: trustDir + "/" + name, CertificateSHA256: digest, Published: fp}
	if err := judgeOnlySet(out.Dir, map[string][]byte{asc: armoured, pgp: cert}, in.Next, digest); err != nil {
		return nil, noMainSet("the new set does not pass the rules of a set with one key: %w", err)
	}
	out.Files = []MainSetFile{{Path: out.Dir + "/" + asc, SHA256: digestHex(armoured), Data: armoured}, {Path: out.Dir + "/" + pgp, SHA256: digest, Data: cert}}
	return out, nil
}

// judgeOnlySet judges the two files of a set with one key, which are in memory, by [personalset.Judge]. digest is the one that the
// caller holds for the certificate.
func judgeOnlySet(dir string, set map[string][]byte, sequence int64, digest string) error {
	var ents []fs.DirEntry
	for _, name := range slices.Sorted(maps.Keys(set)) {
		ents = append(ents, fs.FileInfoToDirEntry(memoryFile{name: name, size: int64(len(set[name]))}))
	}
	_, err := personalset.Judge(dir, ents, func(name string) ([]byte, error) { return bytes.Clone(set[name]), nil }, sequence, digest)
	return err
}

// memoryFile is a plain file of a set that is in memory, as the listing of a folder shows one.
type memoryFile struct {
	name string
	size int64
}

func (f memoryFile) Name() string       { return f.name }
func (f memoryFile) Size() int64        { return f.size }
func (f memoryFile) Mode() fs.FileMode  { return fileMode }
func (f memoryFile) ModTime() time.Time { return time.Time{} }
func (f memoryFile) IsDir() bool        { return false }
func (f memoryFile) Sys() any           { return nil }

// addFound puts found subkeys at the end of the certificate of their main key. A key that any certificate of the set has
// is refused, as one that is there already.
func addFound(certs map[string][]byte, key string, found []openpgp.FoundSubkey) ([]byte, error) {
	for _, f := range found {
		holder, err := holderOf(certs, f)
		if err != nil {
			return nil, noMainSet("a key of the set or of a found subkey cannot be read: %w", err)
		}
		if holder != "" {
			return nil, noMainSet("the found subkey is a key of the set already: the main key %s has it", holder)
		}
	}
	cert, err := openpgp.MergeFoundSubkeys(certs[key], found...)
	if err != nil {
		return nil, noMainSet("the found subkeys are not added: %w", err)
	}
	return cert, nil
}

// holderOf is the fingerprint of the main key whose certificate has the key of a found subkey, under whatever fingerprint
// and with whatever signatures, and "" when none has.
func holderOf(certs map[string][]byte, f openpgp.FoundSubkey) (string, error) {
	keys, err := openpgp.KeyMaterials(f.Packets)
	if err != nil {
		return "", err
	}
	for _, fp := range slices.Sorted(maps.Keys(certs)) {
		have, err := openpgp.KeyMaterials(certs[fp])
		if err != nil {
			return "", err
		}
		if slices.ContainsFunc(keys, func(k string) bool { return slices.Contains(have, k) }) {
			return fp, nil
		}
	}
	return "", nil
}

// addBindings puts the bindings at the end of the certificate of the published key, after its subkeys, so that every
// packet that it has stays in its place. certs are the certificates of the present set, by fingerprint.
func addBindings(old []byte, certs map[string][]byte, published string, bindings [][]byte) ([]byte, error) {
	switch {
	case len(bindings) == 0:
		return nil, noMainSet("there is nothing to add")
	case len(bindings) > openpgp.MaxForeignSubkeys:
		return nil, noMainSet("there are more new subkeys than a certificate holds")
	}
	held := map[string]bool{}
	for _, fp := range slices.Sorted(maps.Keys(certs)) {
		keys, err := openpgp.KeyMaterials(certs[fp])
		if err != nil {
			return nil, noMainSet("a certificate of the set does not split: %w", err)
		}
		for _, k := range keys {
			held[k] = true
		}
	}
	cert := bytes.Clone(old)
	for i, b := range bindings {
		_, sig, err := openpgp.SplitBoundFile(b)
		if err != nil {
			return nil, noMainSet("binding %d is not a subkey and a signature: %w", i, err)
		}
		if issuer, err := openpgp.BindingIssuer(sig); err != nil || issuer != published {
			return nil, noMainSet("binding %d is not signed by the published key", i)
		}
		if !openpgp.IsSubkeyBinding(sig) {
			return nil, noMainSet("the signature of binding %d is not a subkey binding", i)
		}
		keys, err := openpgp.KeyMaterials(b)
		if err != nil || len(keys) != 1 {
			return nil, noMainSet("binding %d holds no key that can be read", i)
		}
		if held[keys[0]] {
			return nil, noMainSet("the key of binding %d is a key of the set already, or is given twice", i)
		}
		held[keys[0]] = true
		cert = append(cert, b...)
	}
	if len(cert) > openpgp.MaxForeignKeyBytes {
		return nil, noMainSet("the certificate would be longer than a certificate may be")
	}
	return cert, verifyAdded(cert)
}

// verifyAdded reads the certificate without the certifications of others. The reader verifies every signature of the
// primary and takes no certificate with a packet that it would not write.
func verifyAdded(cert []byte) error {
	own, _, err := openpgp.SplitCertifications(cert)
	if err != nil {
		return noMainSet("the new certificate does not split: %w", err)
	}
	digest, err := openpgp.ParseHeldDigest(digestHex(own))
	if err != nil {
		return noMainSet("no digest: %w", err)
	}
	key, err := openpgp.ReadForeignCertificate(own, digest)
	if err != nil {
		return noMainSet("the bindings do not verify with the published key: %w", err)
	}
	if key.Primary.Revoked {
		return noMainSet("the published key is revoked")
	}
	return nil
}

// mainSetKeeps holds a new set to the present one: the same files, each one but those of the changed key byte for
// byte, and a certificate of that key that keeps every packet of the present one in its order.
func mainSetKeeps(changed string, present, next map[string][]byte) error {
	if len(present) != len(next) {
		return noMainSet("the new set does not hold the files of the present one")
	}
	for name, data := range present {
		made, ok := next[name]
		switch {
		case !ok:
			return noMainSet("the new set lacks the file %s", name)
		case name == changed+personalset.CertificateExt:
			if err := openpgp.CertExtends(data, made); err != nil {
				return noMainSet("%w", err)
			}
		case name != changed+personalset.ArmouredExt && name != personalset.KeyringFile && !bytes.Equal(data, made):
			return noMainSet("the new set changes the file %s", name)
		}
	}
	return nil
}

// judgeMainSet judges a set that is in memory by [personalset.JudgeSeveral], and holds it to every main key, which
// that function does not ask.
func judgeMainSet(dir string, set map[string][]byte, sequence int64, listed map[string]string, keys []personalset.MainKey) (*personalset.Several, error) {
	var ents, vouches []fs.DirEntry
	for _, name := range slices.Sorted(maps.Keys(set)) {
		if v, ok := strings.CutPrefix(name, personalset.VouchesDir+"/"); ok {
			vouches = append(vouches, setEntry{name: v})
		} else {
			ents = append(ents, setEntry{name: name})
		}
	}
	if len(vouches) > 0 {
		ents = append(ents, setEntry{name: personalset.VouchesDir, dir: true})
	}
	read := func(name string) ([]byte, error) {
		if data, ok := set[name]; ok {
			return bytes.Clone(data), nil
		}
		return nil, fs.ErrNotExist
	}
	judged, err := personalset.JudgeSeveral(dir, ents, vouches, read, sequence, listed, keys)
	if err != nil {
		return nil, err
	}
	if len(judged.Certificates) != len(keys) {
		return nil, fmt.Errorf("the set does not hold every main key: %d of %d", len(judged.Certificates), len(keys))
	}
	return judged, nil
}
