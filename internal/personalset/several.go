package personalset

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/openpgp"
)

// The second form of a personal set holds the certificate and the armoured form of each main key of the person's
// root, and a folder of the vouch files: vouches/openpgp-<new>-by-<signer>.pgp, with the labels of the two keys
// (docs/reference/transitions.md, "The OpenPGP certification"; record 0008, rules 19 to 22).

// KeyringFile is the keyring file of a set whose keys are release primaries: the certificates of the keys as their primaries signed them, in the order
// of the labels, in the one form that [openpgp.ReadKeyring] reads (docs/reference/keyring-package.md, "The first form of the keyring file").
const KeyringFile = "keyring.gpg"

// VouchesDir is the folder of the vouch files of a set with several keys.
const VouchesDir = "vouches"

const (
	vouchPrefix = "openpgp-"
	vouchInfix  = "-by-"
	// maxVouchFile is the most bytes of a vouch file, as the reader of package openpgp takes it.
	maxVouchFile = 128 << 10
	// maxMainKeys is the most keys of one set: one for each label.
	maxMainKeys = 26
	// maxVouchFiles is the most vouch files of one set, and maxSetCertifications the most certifications of other
	// keys that the certificates of a set hold, and that its vouch files hold. Each is held before a signature is
	// verified.
	maxVouchFiles        = 64
	maxSetCertifications = 256
)

// MainKey is what the records of the bundle say of one main key of the person's root: the facts of its root.json.
type MainKey struct {
	// Label is the key's label and Fingerprint its OpenPGP fingerprint.
	Label, Fingerprint string
	// Adopted is true for the adopted key. A key that is not adopted is born on a root card.
	Adopted bool
	// First is true for a born key whose root.json says that the person had no key before (record 0027): it is the first
	// published key, no key certified it, and no key of the bundle is adopted.
	First bool
	// ForSoftware is true for a key whose root.json says for_software: its certificate has the one user ID of a release key, and the set has the
	// keyring file.
	ForSoftware bool
	// VouchedBy is the label of the key that certified a born key, and VouchSHA256 the digest of that vouch file.
	VouchedBy, VouchSHA256 string
}

// VouchName is the name of the vouch file of the key target by the key signer, by their labels.
func VouchName(target, signer string) string {
	return vouchPrefix + target + vouchInfix + signer + CertificateExt
}

func parseVouchName(name string) (target, signer string, ok bool) {
	rest, ok1 := strings.CutPrefix(name, vouchPrefix)
	rest, ok2 := strings.CutSuffix(rest, CertificateExt)
	target, signer, ok3 := strings.Cut(rest, vouchInfix)
	label := func(s string) bool { return len(s) == 1 && s[0] >= 'A' && s[0] <= 'Z' }
	return target, signer, ok1 && ok2 && ok3 && label(target) && label(signer)
}

// SeveralShape says whether the entries of a folder look like a set with several keys and not like a set of one
// key: a folder of vouches, or more than two entries that are named as the files of a personal set are.
func SeveralShape(ents []fs.DirEntry) bool {
	n := 0
	for _, e := range ents {
		switch {
		case e.Name() == VouchesDir:
			return true
		case PersonalNames([]fs.DirEntry{e}):
			n++
		}
	}
	return n > 2
}

// Several is a set with several keys that was judged whole.
type Several struct {
	// Certificates are the certificates of the set, by fingerprint, as their .pgp files hold them.
	Certificates map[string][]byte
	// Published is the fingerprint of the published key.
	Published string
	// Former are the fingerprints of the keys that were published before it, the first one first. Each is revoked, but for
	// a key that a new pair replaces and that is not ended yet (record 0035). It is empty when no key took the place of
	// the first one.
	Former []string
	// Vouches are the vouch files of the set, by name.
	Vouches map[string]Vouch
}

// Vouch is one vouch file of a set.
type Vouch struct {
	// SHA256 is the digest of the file.
	SHA256 string
	// Signed are the digests of the bytes that its certifications sign.
	Signed map[[sha256.Size]byte]bool
	// IssuerRevoked is true when the certificate of the key that certified, as the set holds it, is revoked.
	IssuerRevoked bool
}

// setKey is one key of a set while it is judged.
type setKey struct {
	MainKey
	cert, own []byte
	others    [][]byte
	key       *openpgp.ForeignKey
	certs     []*openpgp.Certification // the certifications of this key that the vouch files hold
	// pair is true for the standby of a new pair: the set has a vouch file of it by the key that the pair replaces, beside
	// the one by the key that its root.json names. See [markPairs].
	pair bool
}

// JudgeSeveral judges a set with several keys in the folder dir. ents are the entries of the folder and vouches
// those of its folder of vouches; read gives the bytes of a file by its path inside the set, with the errors of
// [Judge]; listed is the digest of each file of the set, by that path, as the record that lists the set says it;
// keys are the main keys that the records of the bundle made or adopted. A refusal is an [*Error].
//
// It holds: every file of the folder is listed and every listed file is there, with its digest; each key of the set
// has a .pgp and a .asc file, the armoured form of it; each is a key of the bundle, one of them adopted, exactly
// one that the first birth made to publish (vouched by the adopted key), and every other born key vouched by a key
// that is or was published. In the bundle of a person who had no key before, one key says that it is the first
// ([MainKey.First]) in place of the adopted key and its vouch. A set that only lacks an adopted key is refused.
//
// The published key is that first one, unless its certificate carries a revocation of the primary that verifies and
// exactly one born key that it vouched for is not revoked: then that key is published, and so on. When every key that
// it vouched for is revoked, the one that vouched for a key of its own was published, and the walk goes on from it. No
// successor leaves the revoked key published; two are refused. A set in which no key was taken over holds at least one
// standby that the published key vouched for. A key of a new pair takes the place of the key that vouched for it before
// any of this, revoked or not: it vouched for a standby, and the key before it vouched for that same standby too
// (record 0035). Nobody has such a standby without the key before it. The name of the folder is that of the published key's certificate;
// each certificate is one that its primary signed, with no certification of another key but those that a vouch file
// of it holds, placed as [openpgp.MergeCertifications] places them; a born key has the vouch files by the adopted
// key and by the key that its root.json names, and holds their certifications. Only a standby that another key than
// the adopted one vouched for may lack the adopted key's vouch file, and only when that key's certificate is revoked. A vouch file may be read after a key
// or a user ID of it is revoked. The digest that root.json names is a matter of the chain of records, and the caller
// holds it: see [Several.Vouches].
func JudgeSeveral(dir string, ents, vouches []fs.DirEntry, read func(name string) ([]byte, error), sequence int64, listed map[string]string, keys []MainKey) (*Several, error) {
	names, vouchNames, err := severalNames(ents, vouches)
	if err != nil {
		return nil, err
	}
	hasKeyring := slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return e.Name() == KeyringFile })
	present := map[string]bool{}
	if hasKeyring {
		present[KeyringFile] = true
	}
	for _, fp := range names {
		present[fp+CertificateExt], present[fp+ArmouredExt] = true, true
	}
	for _, v := range vouchNames {
		present[VouchesDir+"/"+v] = true
	}
	for _, p := range slices.Sorted(maps.Keys(present)) {
		if listed[p] == "" {
			return nil, refuse(p, nil, "is not listed by the record that lists the set")
		}
	}
	for _, p := range slices.Sorted(maps.Keys(listed)) {
		if !present[p] {
			return nil, refuse(p, nil, "is listed by the record and is not in the set")
		}
	}
	file := func(name string, limit int) ([]byte, error) {
		b, err := readFile(read, name)
		switch {
		case err != nil:
			return nil, err
		case len(b) > limit:
			return nil, refuse(name, nil, "is longer than such a file may be")
		case digestOf(b) != listed[name]:
			return nil, refuse(name, nil, "does not have the digest that the record lists")
		}
		return b, nil
	}

	// Nothing is verified until the whole set is read and counted.
	byLabel := map[string]*setKey{}
	var all []*setKey
	inside := 0
	for _, fp := range names {
		i := slices.IndexFunc(keys, func(k MainKey) bool { return k.Fingerprint == fp })
		if i < 0 {
			return nil, refuse(fp+CertificateExt, nil, "is the certificate of a key that no record of the bundle made or adopted")
		}
		k := &setKey{MainKey: keys[i]}
		if byLabel[k.Label] != nil {
			return nil, refuse("", nil, "two keys of the set have one label")
		}
		byLabel[k.Label] = k
		all = append(all, k)
		if err := k.read(file, fp); err != nil {
			return nil, err
		}
		if inside += len(k.others); inside > maxSetCertifications {
			return nil, refuse("", nil, "the certificates of the set hold more than "+strconv.Itoa(maxSetCertifications)+" certifications of other keys")
		}
	}
	first, err := firstPublishedOf(byLabel, all)
	if err != nil {
		return nil, err
	}
	markPairs(byLabel, all, vouchNames)

	vouchData := map[string][]byte{}
	held := 0
	for _, name := range vouchNames {
		at := VouchesDir + "/" + name
		target, signer, _ := parseVouchName(name)
		t, s := byLabel[target], byLabel[signer]
		switch {
		case t == nil || s == nil:
			return nil, refuse(at, nil, "names a key that is not a key of the set")
		case t == s || t.Adopted:
			return nil, refuse(at, nil, "certifies a key that is not born on a card, or by itself")
		case first.First && t.VouchedBy != signer && (!t.pair || byLabel[t.VouchedBy].VouchedBy != signer):
			return nil, refuse(at, nil, "certifies a key by another key than the one that its root.json names, and with no adopted key no other key certifies it")
		}
		data, err := file(at, maxVouchFile)
		if err != nil {
			return nil, err
		}
		_, others, err := openpgp.SplitCertifications(data)
		if err != nil {
			return nil, refuse(at, err, "is not a certification of the key by the key in its name")
		}
		if held += len(others); held > maxSetCertifications {
			return nil, refuse("", nil, "the vouch files of the set hold more than "+strconv.Itoa(maxSetCertifications)+" certifications")
		}
		vouchData[name] = data
	}

	for _, k := range all {
		if err := k.verify(); err != nil {
			return nil, err
		}
	}
	published, former, err := publishedOf(all, first)
	if err != nil {
		return nil, err
	}
	if err := judgeKeyring(all, first, hasKeyring, file); err != nil {
		return nil, err
	}
	if path.Base(dir) != SetName(sequence, listed[published.Fingerprint+CertificateExt]) {
		return nil, refuse("", nil, "the name of the folder is not the trust number and the first eight characters of the digest of the certificate of the published key")
	}
	out := &Several{Certificates: map[string][]byte{}, Published: published.Fingerprint, Former: former, Vouches: map[string]Vouch{}}
	for _, name := range vouchNames {
		target, signer, _ := parseVouchName(name)
		t := byLabel[target]
		certs, err := openpgp.ReadStoredCertificationFile(vouchData[name], byLabel[signer].key, t.key)
		if err != nil {
			return nil, refuse(VouchesDir+"/"+name, err, "is not a certification of the key by the key in its name")
		}
		t.certs = append(t.certs, certs...)
		v := Vouch{SHA256: digestOf(vouchData[name]), Signed: map[[sha256.Size]byte]bool{}, IssuerRevoked: byLabel[signer].key.Primary.Revoked}
		for _, c := range certs {
			v.Signed[c.SignedSHA256()] = true
		}
		out.Vouches[name] = v
	}
	for _, k := range all {
		if err := k.embedded(byLabel, out.Vouches); err != nil {
			return nil, err
		}
		out.Certificates[k.Fingerprint] = k.cert
	}
	return out, nil
}

// judgeKeyring holds the keyring file to the certificates of the set. The set of a key for software, which its root.json files say with
// for_software, has the file, and each of its certificates is that of a release key. No other set has one.
func judgeKeyring(all []*setKey, first *setKey, has bool, file func(string, int) ([]byte, error)) error {
	sorted := slices.Clone(all)
	slices.SortFunc(sorted, func(a, b *setKey) int { return strings.Compare(a.Label, b.Label) })
	var want []byte
	var entries []openpgp.KeyringEntry
	for _, k := range sorted {
		want = append(want, k.own...)
		entries = append(entries, openpgp.KeyringEntry{Label: k.Label, Fingerprint: k.Fingerprint})
	}
	release := first != nil && first.ForSoftware
	if slices.ContainsFunc(all, func(k *setKey) bool { return k.ForSoftware != release }) {
		return refuse("", nil, "the root files of the keys of the set say different things about whether the key is for software")
	}
	if release {
		// the subkeys of the certificates are judged as those of every set: here each primary is held to the form of a release key
		primaries, err := openpgp.WithoutSubkeys(want)
		if err == nil {
			_, err = openpgp.ReadKeyring(primaries, entries)
		}
		if err != nil {
			return refuse("", err, "a certificate of a key for software is not that of a release key, with its one user ID")
		}
	}
	switch {
	case !release && has:
		return refuse(KeyringFile, nil, "is in a set that has no keyring file")
	case !release:
		return nil
	case !has:
		return refuse(KeyringFile, nil, "is not in the set, and a set of release keys has it")
	}
	got, err := file(KeyringFile, openpgp.MaxKeyringBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return refuse(KeyringFile, nil, "does not hold the certificates of the keys of the set as their primaries signed them")
	}
	return nil
}

// PublishedOf is the fingerprint of the published key of a set with the certificates certs, by fingerprint, and the
// vouch files with the names vouches, by the rules of [JudgeSeveral]. It is for who makes a set and needs its name
// before the set can be judged: it judges the certificates only, and reads no vouch file.
func PublishedOf(certs map[string][]byte, vouches []string, keys []MainKey) (string, error) {
	byLabel := map[string]*setKey{}
	var all []*setKey
	for _, m := range keys {
		cert := certs[m.Fingerprint]
		own, _, err := openpgp.SplitCertifications(cert)
		if err != nil {
			return "", refuse(m.Fingerprint+CertificateExt, err, "is not a certificate of the form that ritueel writes")
		}
		k := &setKey{MainKey: m, cert: cert, own: own}
		if m.Adopted {
			k.own = cert
		}
		byLabel[k.Label], all = k, append(all, k)
	}
	first, err := firstPublishedOf(byLabel, all)
	if err != nil {
		return "", err
	}
	markPairs(byLabel, all, vouches)
	for _, k := range all {
		if err := k.verify(); err != nil {
			return "", err
		}
	}
	published, _, err := publishedOf(all, first)
	if err != nil {
		return "", err
	}
	return published.Fingerprint, nil
}

// read reads the two files of the key and parts the certifications of others from the certificate. It verifies
// nothing.
func (k *setKey) read(file func(string, int) ([]byte, error), fp string) error {
	pgp, asc := fp+CertificateExt, fp+ArmouredExt
	cert, err := file(pgp, openpgp.MaxForeignKeyBytes)
	if err != nil {
		return err
	}
	armoured, err := file(asc, maxArmoured)
	if err != nil {
		return err
	}
	want, err := openpgp.ArmourPublicKey(cert)
	if err != nil || !bytes.Equal(armoured, want) {
		return refuse(asc, err, "is not exactly the armoured form of the certificate")
	}
	own, others, err := openpgp.SplitCertifications(cert)
	if err != nil {
		return refuse(pgp, err, "is not a certificate of the form that ritueel writes")
	}
	// The adopted key's certificate is read as it stands: the reader refuses a certification of another key in it.
	k.cert, k.own, k.others = cert, cert, others
	if !k.Adopted {
		k.own = own
	}
	return nil
}

// verify reads the certificate of the key, without the certifications of others.
func (k *setKey) verify() error {
	pgp := k.Fingerprint + CertificateExt
	held, err := openpgp.ParseHeldDigest(digestOf(k.own))
	if err == nil {
		k.key, err = openpgp.ReadForeignCertificate(k.own, held)
	}
	if err != nil {
		return refuse(pgp, err, "is not a certificate of the form that ritueel writes")
	}
	if k.key.Primary.Fingerprint != k.Fingerprint {
		return refuse(pgp, nil, "is the certificate of another key than the one in the names")
	}
	return nil
}

// firstKeyOf holds a set in which a key says that it is the first one to that one key, with no adopted key, and returns
// it. It is nil when no key says so.
func firstKeyOf(byLabel map[string]*setKey, all []*setKey) (*setKey, error) {
	i := slices.IndexFunc(all, func(k *setKey) bool { return k.First })
	if i < 0 {
		return nil, nil
	}
	first := all[i]
	for _, k := range all {
		switch {
		case k == first:
		case k.First:
			return nil, refuse("", nil, "the set holds two keys that say that there was no key before them")
		case k.Adopted:
			return nil, refuse("", nil, "the set holds an adopted key and a key that says that there was no key before it")
		case byLabel[k.VouchedBy] == nil:
			return nil, refuse(k.Fingerprint+CertificateExt, nil, "is of a key that was vouched by a key that is not in the set")
		}
	}
	if first.VouchedBy != "" {
		return nil, refuse(first.Fingerprint+CertificateExt, nil, "is of a key that says that there was no key before it, and that another key vouched for it")
	}
	return first, nil
}

// firstPublishedOf holds the set to one adopted key and one key that it vouched for to publish, and returns that one. In
// a set of a person who had no key before it is the key that says so ([firstKeyOf]).
func firstPublishedOf(byLabel map[string]*setKey, all []*setKey) (*setKey, error) {
	if first, err := firstKeyOf(byLabel, all); first != nil || err != nil {
		return first, err
	}
	var adopted, published *setKey
	for _, k := range all {
		if k.Adopted {
			if adopted != nil {
				return nil, refuse("", nil, "the set holds two adopted keys")
			}
			adopted = k
		}
	}
	if adopted == nil {
		return nil, refuse("", nil, "the set does not hold the adopted key")
	}
	for _, k := range all {
		if k.Adopted {
			continue
		}
		if byLabel[k.VouchedBy] == nil {
			return nil, refuse(k.Fingerprint+CertificateExt, nil, "is of a key that was vouched by a key that is not in the set")
		}
		if k.VouchedBy == adopted.Label {
			if published != nil {
				return nil, refuse("", nil, "the set holds a second published key")
			}
			published = k
		}
	}
	if published == nil {
		return nil, refuse("", nil, "the set holds no published key, one that the adopted key vouched for")
	}
	return published, nil
}

// markPairs marks the standby of each new pair (record 0035, rule 4): a born key with a vouch file by the born key that vouched
// for the key that vouched for it. The birth of a pair is the one ceremony that makes such a file, and only the key that
// the pair replaces can sign it. Every vouch file of a set is verified with the set, so the name is enough here.
func markPairs(byLabel map[string]*setKey, all []*setKey, vouches []string) {
	for _, k := range all {
		by := byLabel[k.VouchedBy]
		if k.Adopted || by == nil || by.Adopted {
			continue
		}
		old := byLabel[by.VouchedBy]
		k.pair = old != nil && !old.Adopted && slices.Contains(vouches, VouchName(k.Label, old.Label))
	}
}

// publishedOf walks from the first published key to the published one, over the keys that a new pair replaces and over
// those that are revoked, and returns it with the fingerprints of those keys. The certificates of the keys are verified,
// and [markPairs] marked the keys.
func publishedOf(all []*setKey, first *setKey) (*setKey, []string, error) {
	vouchedBy := func(k *setKey) []*setKey {
		return slices.DeleteFunc(slices.Clone(all), func(o *setKey) bool { return o.Adopted || o == first || o.VouchedBy != k.Label })
	}
	published, former := first, []string(nil)
	chain := map[string]bool{first.Label: true} // the labels of the keys that are or were published
	for {
		pairs := slices.DeleteFunc(vouchedBy(published), func(o *setKey) bool {
			return !slices.ContainsFunc(vouchedBy(o), func(s *setKey) bool { return s.pair })
		})
		if len(pairs) > 1 {
			return nil, nil, refuse(published.Fingerprint+CertificateExt, nil, "is of a key that two new pairs of keys replace, and only one pair can")
		}
		if len(pairs) == 1 {
			former = append(former, published.Fingerprint)
			published = pairs[0]
			chain[published.Label] = true
			continue
		}
		if !published.key.Primary.Revoked {
			break
		}
		next := slices.DeleteFunc(vouchedBy(published), func(o *setKey) bool { return o.key.Primary.Revoked })
		if len(next) == 0 {
			next = slices.DeleteFunc(vouchedBy(published), func(o *setKey) bool { return len(vouchedBy(o)) == 0 })
		}
		if len(next) == 0 {
			break
		}
		if len(next) > 1 {
			return nil, nil, refuse(published.Fingerprint+CertificateExt, nil, "is of a revoked published key with more than one standby that could take its place")
		}
		former = append(former, published.Fingerprint)
		published = next[0]
		chain[published.Label] = true
	}
	for _, k := range all {
		if !k.Adopted && k != first && !chain[k.VouchedBy] {
			return nil, nil, refuse(k.Fingerprint+CertificateExt, nil, "is of a standby key that the published key did not vouch for")
		}
	}
	// The history carries no signature, so who can write the bundle can take the published key out of it and give a
	// standby the adopted key's vouch only. A birth makes a standby that the published key certifies, and that
	// certification is verified with the rest of the set. A standby that took over leaves the set with none.
	if len(vouchedBy(first)) == 0 {
		return nil, nil, refuse("", nil, "the set holds no standby that the published key vouched for")
	}
	return published, former, nil
}

// embedded judges the certifications inside the certificate of the key against those of its vouch files.
func (k *setKey) embedded(byLabel map[string]*setKey, vouches map[string]Vouch) error {
	if k.Adopted {
		return nil
	}
	pgp := k.Fingerprint + CertificateExt
	bySignature := map[string]*openpgp.Certification{}
	for _, c := range k.certs {
		bySignature[string(c.Signature())] = c
	}
	// inside are the certifications of others in the certificate, in its order.
	var inside []*openpgp.Certification
	held := map[string]bool{}
	for _, other := range k.others {
		c := bySignature[string(other)]
		if c == nil {
			return refuse(pgp, nil, "holds a certification of another key that no vouch file of the set holds")
		}
		inside = append(inside, c)
		held[string(other)] = true
	}
	if len(inside) > 0 {
		merged, err := openpgp.MergeCertifications(k.own, inside...)
		if err != nil || !bytes.Equal(merged, k.cert) {
			return refuse(pgp, err, "does not hold the certifications of other keys where ritueel writes them")
		}
	}
	var adopted *setKey
	for _, o := range byLabel {
		if o.Adopted {
			adopted = o
		}
	}
	// The certifications of a born key by the adopted key (record 0008, rule 22) and by the key that its root.json
	// names are vouch files of the set and are inside its certificate. No key certified the first key of a person who had
	// none, and [firstPublishedOf] holds a set with no adopted key to such a key.
	type signerOf struct {
		key  *setKey
		what string
	}
	var signers []signerOf
	if adopted != nil {
		signers = append(signers, signerOf{adopted, "the adopted key"})
	}
	if !k.First && (adopted == nil || k.VouchedBy != adopted.Label) {
		signers = append(signers, signerOf{byLabel[k.VouchedBy], "the key that vouched for it"})
	}
	if k.pair {
		signers = append(signers, signerOf{byLabel[byLabel[k.VouchedBy].VouchedBy], "the key that its pair replaces"})
	}
	for _, s := range signers {
		if _, ok := vouches[VouchName(k.Label, s.key.Label)]; !ok {
			// A revoked adopted key certifies nothing, so a standby born after that has no vouch of it. The revocation
			// is one that verified. The vouch of the key that root.json names is always needed.
			if s.key == adopted && k.VouchedBy != adopted.Label && adopted.key.Primary.Revoked {
				continue
			}
			return refuse(VouchesDir, nil, "has no vouch file of the key "+k.Label+" by "+s.what)
		}
		for _, c := range k.certs {
			if c.Issuer() == s.key.Fingerprint && !held[string(c.Signature())] {
				return refuse(pgp, nil, "does not hold the certification of "+s.what)
			}
		}
	}
	return nil
}

// severalNames reads the names of a set with several keys: the fingerprints, in order, and the vouch files.
func severalNames(ents, vouches []fs.DirEntry) (fingerprints, vouchNames []string, err error) {
	if len(ents) > 2*maxMainKeys+2 || len(vouches) > maxVouchFiles {
		return nil, nil, refuse("", nil, "the folder holds more files than a set does")
	}
	files := map[string]int{}
	folder := false
	for _, e := range ents {
		n := e.Name()
		switch {
		case n == VouchesDir && e.IsDir():
			folder = true
		case n == KeyringFile && e.Type().IsRegular():
		case !PersonalNames([]fs.DirEntry{e}):
			return nil, nil, refuse(n, nil, "is not a file of a set with several keys")
		case !e.Type().IsRegular():
			return nil, nil, refuse(n, nil, "is not a plain file")
		default:
			files[n[:40]]++
		}
	}
	if !folder {
		return nil, nil, refuse("", nil, "a set with several keys has a folder of vouches")
	}
	for _, fp := range slices.Sorted(maps.Keys(files)) {
		if files[fp] != 2 {
			return nil, nil, refuse(fp+CertificateExt, nil, "a key of the set has not both its .pgp and its .asc file")
		}
		fingerprints = append(fingerprints, fp)
	}
	for _, e := range vouches {
		at := VouchesDir + "/" + e.Name()
		if _, _, ok := parseVouchName(e.Name()); !ok || !e.Type().IsRegular() {
			return nil, nil, refuse(at, nil, "is not a vouch file")
		}
		vouchNames = append(vouchNames, e.Name())
	}
	slices.Sort(vouchNames)
	return fingerprints, vouchNames, nil
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
