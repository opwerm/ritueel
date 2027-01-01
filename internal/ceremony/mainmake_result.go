package ceremony

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// This file makes the files of a birth from the signatures that were made, and reads each of them back before
// anything is returned: with the readers of ritueel, with a second library and with the rules of a trust set.

// bornResult is the file result.json of the attestation of a born key (docs/reference/cards.md, "result.json").
type bornResult struct {
	Version           int64           `json:"version"`
	Store             string          `json:"store"`
	Serial            string          `json:"serial"`
	Firmware          string          `json:"firmware"`
	FormFactor        string          `json:"form_factor,omitempty"`
	Keys              []bornResultKey `json:"keys"`
	AttestationBundle struct {
		Version string `json:"version"`
		SHA256  string `json:"sha256"`
	} `json:"attestation_bundle"`
	ExtraIntermediates bool   `json:"extra_intermediates"`
	CheckedAt          string `json:"checked_at"`
	// RecoveryMLKEM1024 says for a person where the other half of a company's recovery pair was made.
	RecoveryMLKEM1024 string `json:"recovery_mlkem1024,omitempty"`
}

type bornResultKey struct {
	Purpose         string `json:"purpose"`
	Row             int64  `json:"row"`
	Slot            string `json:"slot"`
	PublicKeySHA256 string `json:"public_key_sha256"`
	PINPolicy       string `json:"pin_policy"`
	TouchPolicy     string `json:"touch_policy"`
}

// keyFiles are the certificate and the revocations of one new key while the files are made.
type keyFiles struct {
	merged  []byte
	library *packet.PublicKey
}

// result makes the files and reads them back.
func (m *mainMaker) result() error {
	b, t := m.birth, m.in.Plan.Time
	libraries := map[string]*packet.PublicKey{}
	prints := map[string]string{}
	keys := map[string]*openpgp.ForeignKey{}
	certificates := map[string][]byte{}
	if a := b.Adopted; a != nil {
		adoptedKey, err := libraryKey(m.in.AdoptedCertificate)
		if err != nil {
			return ownErr(err, "the second library does not read the adopted key")
		}
		libraries[a.Label], prints[a.Label], keys[a.Label], certificates[a.Label] = adoptedKey, a.Fingerprint, m.adopted, m.in.AdoptedCertificate
	}
	if c := b.Certifier; c != nil {
		lib, err := libraryKey(m.certifierOwn)
		if err != nil || fmt.Sprintf("%x", lib.Fingerprint) != c.Fingerprint {
			return ownErr(err, "the second library does not read the certificate of the key %s", c.Label)
		}
		// the certificate is not written anew: its digest names the set, and it is no file of this birth
		libraries[c.Label], keys[c.Label], certificates[c.Label] = lib, m.certifier, m.in.Certifier.Certificate
	}
	made := map[string]*keyFiles{}
	for _, k := range m.keys {
		label := k.plan.Label
		lib, err := libraryKey(k.cert)
		if err != nil || fmt.Sprintf("%x", lib.Fingerprint) != k.fingerprint {
			return ownErr(err, "the second library does not read the certificate of the key %s as the key of the card", label)
		}
		libraries[label], prints[label], keys[label], made[label] = lib, k.fingerprint, k.foreign, &keyFiles{library: lib}
	}

	// The signatures, by the second library, and the certifications by signer and target.
	vouched := map[[2]string][]*openpgp.Certification{}
	revocations := map[string][]signedPacket{}
	for _, s := range m.signed {
		label, _, _ := strings.Cut(s.at.Subject, "/")
		p, err := packet.Read(bytes.NewReader(s.pkt))
		if err != nil {
			return ownErr(err, "the signature %d does not read", s.at.N)
		}
		sig, ok := p.(*packet.Signature)
		if !ok {
			return ownf("the signature %d is not a signature packet", s.at.N)
		}
		signer, target := libraries[s.at.Key], libraries[label]
		switch s.at.Kind {
		case kindPrimaryRevocation:
			revocations[label] = append(revocations[label], s)
			err = signer.VerifyRevocationSignature(sig)
		default:
			id := m.userID(label, s.at.Subject)
			err = signer.VerifyUserIdSignature(id, target, sig)
			if s.certification != nil {
				vouched[[2]string{label, s.at.Key}] = append(vouched[[2]string{label, s.at.Key}], s.certification)
			}
		}
		if err != nil {
			return ownErr(err, "the signature %d does not verify with a second library", s.at.N)
		}
	}

	// published certifies the standby: the first key of two, or the certifier of one. It names the folder of the set. both certifies each new key: the
	// adopted key, or the published key that a new pair replaces.
	published, standby, both := m.keys[0].plan.Label, m.keys[len(m.keys)-1].plan.Label, ""
	switch {
	case b.NewPair():
		both = b.Certifier.Label
	case b.Certifier != nil:
		published = b.Certifier.Label
	}
	if b.Adopted != nil {
		both = b.Adopted.Label
	}
	vouchFiles := map[string][]byte{}
	for _, pair := range b.VouchPairs() {
		data, err := openpgp.CertificationFile(vouched[pair]...)
		if err == nil {
			_, err = openpgp.ReadCertificationFile(data, keys[pair[1]], keys[pair[0]])
		}
		if err != nil {
			return ownErr(err, "the vouch file of the key %s by the key %s was not made", pair[0], pair[1])
		}
		vouchFiles[personalset.VouchName(pair[0], pair[1])] = data
	}

	// The certificates, each with the certifications of others that the set holds inside it.
	for _, k := range m.keys {
		label := k.plan.Label
		inside := slices.Clone(vouched[[2]string{label, both}])
		if label == standby {
			inside = append(inside, vouched[[2]string{label, published}]...)
		}
		merged := bytes.Clone(k.cert)
		if len(inside) != 0 { // no key certifies the first published key of a person who had none before
			var err error
			if merged, err = openpgp.MergeCertifications(k.cert, inside...); err != nil {
				return ownErr(err, "the certificate of the key %s was not made", label)
			}
		}
		made[label].merged, certificates[label] = merged, merged
	}
	// The rules of a set do not ask for every certification, so each one that was signed is looked for.
	for _, s := range m.signed {
		label, _, _ := strings.Cut(s.at.Subject, "/")
		if s.at.Kind == kindOpenPGPVouch && !bytes.Contains(certificates[label], s.pkt) {
			return ownf("the certificate of the key %s lacks the certification of the signature %s", label, strconv.FormatInt(s.at.N, 10))
		}
	}

	m.made.SetDir = trustDir + "/" + personalset.SetName(m.sequence, digestHex(certificates[published]))
	inSet := map[string][]byte{}
	var labels []string
	for _, k := range m.keys {
		labels = append(labels, k.plan.Label)
	}
	if b.Certifier == nil && b.Adopted != nil {
		labels = append(labels, b.Adopted.Label)
	}
	for _, label := range labels {
		armoured, err := openpgp.ArmourPublicKey(certificates[label])
		if err != nil {
			return ownErr(err, "the armoured form of the certificate of the key %s was not made", label)
		}
		if err := armourReadsBack(armoured, certificates[label]); err != nil {
			return err
		}
		inSet[prints[label]+".pgp"], inSet[prints[label]+".asc"] = certificates[label], armoured
	}
	for name, data := range vouchFiles {
		inSet[personalset.VouchesDir+"/"+name] = data
	}
	if softwareBirth(b) {
		keyring, err := m.softwareKeyring()
		if err != nil {
			return err
		}
		inSet[personalset.KeyringFile] = keyring
	}
	for name, data := range inSet {
		m.made.Files = append(m.made.Files, MainKeyFile{Path: m.made.SetDir + "/" + name, Data: data})
	}

	m.made.Evidence = map[string]map[string]any{}
	var mainKeys []personalset.MainKey
	if b.Certifier == nil && b.Adopted != nil {
		mainKeys = append(mainKeys, personalset.MainKey{Label: b.Adopted.Label, Fingerprint: b.Adopted.Fingerprint, Adopted: true})
	}
	for _, k := range m.keys {
		root, err := m.bornFiles(k, revocations[k.plan.Label], vouchFiles)
		if err != nil {
			return err
		}
		main := personalset.MainKey{Label: root.Label, Fingerprint: root.OpenPGPFingerprint, First: root.NoEarlierKey, ForSoftware: root.ForSoftware, VouchedBy: root.VouchedBy}
		if root.Vouches != nil {
			main.VouchSHA256 = root.Vouches.OpenPGPSHA256
		}
		mainKeys = append(mainKeys, main)
		for _, s := range revocations[k.plan.Label] {
			if err := revokes(k, s.pkt, t); err != nil {
				return err
			}
		}
	}
	slices.SortFunc(m.made.Files, func(a, b MainKeyFile) int { return strings.Compare(a.Path, b.Path) })
	if b.Certifier == nil {
		if err := judgeBornSet(m.made.SetDir, inSet, m.sequence, mainKeys); err != nil {
			return ownErr(err, "the new trust set does not pass the rules of a set with several keys: %v", err)
		}
		return m.asPlanned(prints)
	}
	// the set as a whole has files that this step does not get, so the own files of each new key are judged
	for _, k := range m.keys {
		pairs := slices.DeleteFunc(b.VouchPairs(), func(p [2]string) bool { return p[0] != k.plan.Label })
		if err := judgeBornKey(k, inSet, vouchFiles, pairs, keys); err != nil {
			return ownErr(err, "the files of the new key do not pass the rules of a key of a set: %v", err)
		}
	}
	return m.asPlanned(prints)
}

// judgeBornKey judges the files of one born key from the bytes, by the rules that a trust set holds such a key to: its
// certificate is one that its primary signed, with exactly the certifications of the vouch files, where ritueel writes
// them.
func judgeBornKey(k *mainKey, inSet, vouchFiles map[string][]byte, pairs [][2]string, keys map[string]*openpgp.ForeignKey) error {
	cert := inSet[k.fingerprint+personalset.CertificateExt]
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil || !bytes.Equal(armoured, inSet[k.fingerprint+personalset.ArmouredExt]) {
		return ownErr(err, "the armoured form is not that of the certificate")
	}
	own, others, err := openpgp.SplitCertifications(cert)
	if err != nil || !bytes.Equal(own, k.cert) {
		return ownErr(err, "the certificate does not hold what its primary signed")
	}
	read, err := readCertificate(own)
	if err != nil || read.Primary.Fingerprint != k.fingerprint {
		return ownErr(err, "the certificate is not of the key")
	}
	held := map[string]*openpgp.Certification{}
	for _, pair := range pairs {
		certs, err := openpgp.ReadStoredCertificationFile(vouchFiles[personalset.VouchName(pair[0], pair[1])], keys[pair[1]], read)
		if err != nil || len(certs) != len(k.plan.UserIDs) {
			return ownErr(err, "a vouch file does not certify each user ID of the key")
		}
		for _, c := range certs {
			held[string(c.Signature())] = c
		}
	}
	var inside []*openpgp.Certification
	for _, other := range others {
		c := held[string(other)]
		if c == nil {
			return ownf("the certificate holds a certification that no vouch file holds, or one twice")
		}
		inside = append(inside, c)
		delete(held, string(other))
	}
	if len(held) != 0 {
		return ownf("the certificate lacks a certification of a vouch file")
	}
	merged, err := openpgp.MergeCertifications(own, inside...)
	if err != nil || !bytes.Equal(merged, cert) {
		return ownErr(err, "the certifications are not where ritueel writes them")
	}
	return nil
}

// userID is the text of the user ID that the subject of a signature names.
func (m *mainMaker) userID(label, subject string) string {
	for _, k := range m.keys {
		for j, id := range k.plan.UserIDs {
			if k.plan.Label == label && userIDWord(label, j+1) == subject {
				return id
			}
		}
	}
	return ""
}

// bornFiles makes the root.json, the attestation files and the revocation files of one key.
func (m *mainMaker) bornFiles(k *mainKey, revs []signedPacket, vouchFiles map[string][]byte) (*files.RootJSON, error) {
	p, e := k.plan, k.born.Evidence
	// the published key of two vouched for the standby, and the adopted key, or the published key that the two replace, for the published one; with no
	// earlier key, nothing vouched for the published one
	var by string
	switch {
	case p.Label != m.keys[0].plan.Label:
		by = m.keys[0].plan.Label
	case m.birth.Certifier != nil:
		by = m.birth.Certifier.Label
	case m.birth.NoEarlierKey:
	default:
		by = m.birth.Adopted.Label
	}
	digests := map[string]string{}
	primary, err := openpgp.NewPrimaryKey(k.pub, m.in.Plan.Time)
	if err != nil {
		return nil, ownErr(err, "the key %s is not a primary", p.Label)
	}
	for _, s := range revs {
		var buf bytes.Buffer
		w, err := armor.Encode(&buf, openpgp.RevocationArmourType, nil)
		if err == nil {
			_, err = w.Write(s.pkt)
		}
		if err == nil {
			err = w.Close()
		}
		if err != nil {
			return nil, ownErr(err, "a revocation file of the key %s was not written", p.Label)
		}
		buf.WriteByte('\n')
		read, err := openpgp.ReadSignatureFile(buf.Bytes())
		if err != nil || !bytes.Equal(read, s.pkt) {
			return nil, ownErr(err, "a revocation file of the key %s does not read back", p.Label)
		}
		r, err := openpgp.ReadRevocation(read, primary)
		if err != nil || r.Reason.Text != s.at.Reason {
			return nil, ownErr(err, "a revocation of the key %s does not read back", p.Label)
		}
		digests[s.at.Reason] = r.SHA256
		m.made.Revocations = append(m.made.Revocations, files.RevocationEntry{Label: p.Label, Reason: s.at.Reason, SHA256: r.SHA256})
		m.made.RevocationFiles = append(m.made.RevocationFiles, MainKeyFile{Path: k.fingerprint + "." + s.at.Reason + ".asc", Data: buf.Bytes()})
	}
	root := &files.RootJSON{
		Label: p.Label, Store: files.StorePIV, Test: m.test, CreatedAt: timeText(m.in.Plan.Time),
		OpenPGPFingerprint: k.fingerprint, OpenPGPCreated: p.Created, Revocations: digests,
		StoreRef: &files.StoreRef{Serial: p.Serial, Row: p.Row}, VouchedBy: by, NoEarlierKey: by == "",
		ForSoftware: m.birth.ForSoftware,
	}
	if by != "" {
		root.Vouches = &files.Vouches{OpenPGPSHA256: digestHex(vouchFiles[personalset.VouchName(p.Label, by)])}
	}
	root.Version = root.LowestVersion()
	raw, err := root.Canonical()
	if err == nil {
		_, err = files.ReadRootJSON(raw)
	}
	if err != nil {
		return nil, ownErr(err, "the root.json of the key %s was not made: %v", p.Label, err)
	}

	policy := string(e.PINPolicy)
	result := bornResult{Version: files.FormatVersion, Store: files.StorePIV, Serial: e.Serial, Firmware: e.Firmware,
		FormFactor: e.Details[attest.DetailFormFactor], CheckedAt: timeText(m.in.Plan.Time),
		Keys: []bornResultKey{{Purpose: mainKeyPurpose, Row: p.Row, Slot: p.Slot, PublicKeySHA256: digestHex(k.born.SPKI), PINPolicy: policy, TouchPolicy: e.TouchPolicy}}}
	result.AttestationBundle.Version = e.Details[attest.DetailBundleVersion]
	result.AttestationBundle.SHA256 = e.Details[attest.DetailBundleSHA256]
	resultRaw, err := canonjson.Marshal(result)
	if err != nil {
		return nil, ownErr(err, "the result of the attestation of the key %s was not written", p.Label)
	}
	paths := files.BornAttestationPaths(root)
	if len(paths) != 3 {
		return nil, ownf("the key %s is not read as a born key", p.Label)
	}
	out := []MainKeyFile{
		{Path: rootJSONPath(p.Label), Data: raw},
		{Path: paths[0], Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.born.Attestation})},
		{Path: paths[1], Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.born.Signer})},
		{Path: paths[2], Data: resultRaw},
	}
	artifacts := make([]files.FileRef, len(out))
	for i, f := range out {
		artifacts[i] = files.FileRef{Path: f.Path, SHA256: digestHex(f.Data)}
	}
	if err := files.CheckBornArtifacts(root, artifacts); err != nil {
		return nil, ownErr(err, "the attestation files of the key %s are not whole", p.Label)
	}
	m.made.Files = append(m.made.Files, out...)
	evidence := map[string]any{
		attest.DetailSlot: p.Slot, attest.DetailSerial: e.Serial, attest.DetailPolicyRead: true,
		attest.DetailBundleVersion: result.AttestationBundle.Version, attest.DetailBundleSHA256: result.AttestationBundle.SHA256,
		"firmware": e.Firmware, "pin_policy": policy, "touch": e.TouchPolicy,
	}
	if result.FormFactor != "" {
		evidence[attest.DetailFormFactor] = result.FormFactor
	}
	m.made.Evidence[p.Label] = evidence
	return root, nil
}

// revokes holds that a revocation, put right after the primary key of the certificate, revokes the key, for the
// reader of ritueel and for a second library.
func revokes(k *mainKey, revocation []byte, at time.Time) error {
	// The primary key packet of a P-384 key has the new format and a length of one octet.
	cert := k.cert
	if len(cert) < 2 || cert[0] != 0xC6 || cert[1] >= 192 || 2+int(cert[1]) > len(cert) {
		return ownf("the certificate of the key %s does not start with its primary key", k.plan.Label)
	}
	cut := 2 + int(cert[1])
	revoked := slices.Concat(cert[:cut], revocation, cert[cut:])
	held, err := openpgp.ParseHeldDigest(digestHex(revoked))
	if err != nil {
		return ownErr(err, "no digest")
	}
	read, err := openpgp.ReadForeignCertificate(revoked, held)
	if err != nil || !read.Primary.Revoked {
		return ownErr(err, "a revocation of the key %s does not revoke it", k.plan.Label)
	}
	entities, err := pgp.ReadKeyRing(bytes.NewReader(revoked))
	if err != nil || len(entities) != 1 || !entities[0].Revoked(at) {
		return ownErr(err, "a second library does not read the key %s as revoked", k.plan.Label)
	}
	return nil
}

// asPlanned holds the files that were made to the files that the plan says the run writes.
func (m *mainMaker) asPlanned(prints map[string]string) error {
	replace := []string{fmt.Sprintf("trust/%d-*", m.sequence), m.made.SetDir}
	for label, fp := range prints {
		replace = append(replace, "<fingerprint of "+label+">", fp)
	}
	r := strings.NewReplacer(replace...)
	held := func(planned []string, made []MainKeyFile) bool {
		var want, have []string
		for _, p := range planned {
			want = append(want, r.Replace(p))
		}
		for _, f := range made {
			have = append(have, f.Path)
		}
		slices.Sort(want)
		slices.Sort(have)
		return slices.Equal(want, have)
	}
	if !held(m.birth.Writes, m.made.Files) || !held(m.birth.RevocationFiles, m.made.RevocationFiles) {
		return ownf("the files that were made are not those that the plan lists")
	}
	return nil
}

// judgeBornSet judges the new set as a later ceremony and the history do, from the bytes.
func judgeBornSet(dir string, set map[string][]byte, sequence int64, keys []personalset.MainKey) error {
	var ents, vouches []fs.DirEntry
	ents = append(ents, setEntry{name: personalset.VouchesDir, dir: true})
	listed := map[string]string{}
	for name, data := range set {
		listed[name] = digestHex(data)
		if v, ok := strings.CutPrefix(name, personalset.VouchesDir+"/"); ok {
			vouches = append(vouches, setEntry{name: v})
		} else {
			ents = append(ents, setEntry{name: name})
		}
	}
	read := func(name string) ([]byte, error) {
		if data, ok := set[name]; ok {
			return bytes.Clone(data), nil
		}
		return nil, fs.ErrNotExist
	}
	judged, err := personalset.JudgeSeveral(dir, ents, vouches, read, sequence, listed, keys)
	if err != nil {
		return err
	}
	if len(judged.Certificates) != len(keys) {
		return ownf("the set holds %s keys", strconv.Itoa(len(judged.Certificates)))
	}
	return nil
}

// setEntry is an entry of the folder of a set that is in memory only.
type setEntry struct {
	name string
	dir  bool
}

func (e setEntry) Name() string { return e.name }
func (e setEntry) IsDir() bool  { return e.dir }
func (e setEntry) Type() fs.FileMode {
	if e.dir {
		return fs.ModeDir
	}
	return 0
}
func (e setEntry) Info() (fs.FileInfo, error) { return nil, io.ErrUnexpectedEOF }
