package history

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/recoverypair"
	"ritueel.id/ritueel/internal/wanted"
)

// The birth of a company's root on two root cards (record 0003, rules 3 and 31), and the closing record of a birth
// that stopped. The record of a completed birth is held to its plan, to the two root.json files, to the journal of
// births, to the sealed files of the two cards and to its trust set. The trust set that a stopped birth left is not
// trust.

// companyKey is one key pair of a company's label, as its root.json names it. print is empty for a certificate root,
// whose root.json says that it is one.
type companyKey struct {
	pin, print string
	// inCloud is true for a key in the cloud key service, and false for one on a card. card is the name of the card file that
	// the plan of its ceremony has for the card.
	inCloud bool
	card    string
}

// The kinds of signature of a company's keys on cards, by the key that makes them.
var (
	companyX509Kinds    = []string{"root-certificate", "root-removal", "root-list", files.KindCrossCertificate, kindIntermediate, kindCRL}
	companyOpenPGPKinds = []string{"primary-self-signature", "primary-revocation", files.KindOpenPGPVouch}
)

// companySetFiles are the files of the trust set of a company. A certificate root, which a plan names and nothing that is
// missing shows, has no keyring.
func companySetFiles(certificateOnly bool) []string {
	names := []string{"root-list.json", "root-list.jws", "ca-bundle.pem"}
	if !certificateOnly {
		names = append(names, "keyring.gpg")
	}
	return names
}

// signerKey is what the journal of signatures must name for a signature of this kind by the label: the fingerprint of
// a person's main key, or for a company's label the pin or the fingerprint as the kind says.
func (ck *checker) signerKey(label, kind string) (string, bool) {
	if m, ok := ck.mainKey(label); ok {
		return m.Fingerprint, true
	}
	k, ok := ck.companyKeys[label]
	switch {
	case ok && slices.Contains(companyX509Kinds, kind):
		return k.pin, true
	case ok && k.print != "" && slices.Contains(companyOpenPGPKinds, kind):
		return k.print, true
	}
	return "", false
}

// companyBirthRecord reports whether rec is the record of a company's birth.
func companyBirthRecord(rec *files.Record) bool {
	_, ok := files.CompanyKeyLabels(rec.Applied)
	return ok
}

// judgeCompany judges what the record that was read last says of a company's root: it hands a completed ceremony to its
// kind in [companyCeremonies].
func (ck *checker) judgeCompany(folder string, rec *files.Record) error {
	bad := ck.badRecord(folder)
	switch {
	case rec.Command == files.CommandClose:
		ck.noteClosedCrosses(rec)
		cp, err := ck.planOfClosed(rec.Closes.Ceremony, rec.Closes.AttemptSHA256)
		if err == nil && cp.company != nil && cp.why != "" {
			bad("it closes %s, and %s", cp.company.name, cp.why)
		}
		return err
	case rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted:
		return nil
	}
	kind := companyCeremonyOfRecord(rec)
	for _, a := range rec.Artifacts {
		if _, ok := rootJSONLabel(a.Path); !ok {
			continue
		}
		data, err := ck.listedBytes(a)
		if err != nil {
			return err
		}
		r, rerr := files.ReadRootJSON(data)
		switch {
		case rerr != nil || kind != nil && kind.makes != nil && kind.makes(r):
		case r.CompanyOnCard():
			bad("it lists the root.json of a company's key on a card, and applied does not say %s", files.ChangeMakeCompanyKey)
		case r.CompanyInCloud():
			bad("it lists the root.json of a company's key in the cloud key service, and applied does not say %s", files.ChangeMakeCloudKey)
		}
	}
	if kind == nil {
		return nil
	}
	return kind.judge(ck, folder, rec)
}

// badRecord adds findings about the record of the ceremony.
func (ck *checker) badRecord(folder string) func(format string, args ...any) {
	return func(format string, args ...any) {
		ck.col.add(RecordInvalid, "history/"+folder+"/"+files.RecordFile, fmt.Sprintf(format, args...))
	}
}

// judgeCompanyBirth judges the record of a completed birth of a company's root.
func (ck *checker) judgeCompanyBirth(folder string, rec *files.Record) error {
	bad := ck.badRecord(folder)
	labels, _ := files.CompanyKeyLabels(rec.Applied)
	p, why, err := ck.planOfRecord(folder, rec)
	switch {
	case err != nil:
		return err
	case why != "":
		bad("%s", why)
		return nil
	case p == nil:
		return nil // the finding of the listed plan says it
	case p.CompanyBirth == nil || !slices.EqualFunc(p.CompanyBirth.Keys, labels, func(k files.CompanyKeyPlan, l string) bool { return k.Label == l }):
		bad("its plan is not the plan of the birth of these two labels")
		return nil
	case *p.TrustSequence != rec.TrustSequence:
		bad("its trust_sequence is not that of its plan")
	}
	plan := p.CompanyBirth.Keys
	ck.companyBorn = p.CompanyBirth

	roots := make([]*files.RootJSON, len(labels))
	for i, label := range labels {
		path := "roots/" + label + "/" + files.RootJSONFile
		n := slices.IndexFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == path })
		data, err := ck.listedBytes(rec.Artifacts[n]) // the reader of records holds a birth to both
		if err != nil || data == nil {
			return err
		}
		r, rerr := files.ReadRootJSON(data)
		switch {
		case rerr != nil:
			bad("the root.json of %s cannot be read: %s", label, rerr)
			return nil
		case r.Label != label || !r.CompanyOnCard() || r.Added():
			bad("the root.json of %s is not that of a company's key of this label on a card", label)
			return nil
		case r.CertificateOnly != p.CompanyBirth.CertificateOnly:
			bad("the root.json of %s and the plan do not agree whether this is a certificate root, which has no OpenPGP primary", label)
			return nil
		case r.StoreRef.Serial != plan[i].Serial || r.StoreRef.Row != plan[i].Row:
			bad("the root.json of %s names another card or row than the plan", label)
		}
		roots[i] = r
		if err := files.CheckCompanyArtifacts(r, rec.Artifacts); err != nil {
			bad("%s", err)
			continue
		}
		ck.noteCompanyKey(label, companyKey{pin: r.X509SPKISHA256, print: r.OpenPGPFingerprint, card: plan[i].Card}, bad)
	}
	a, b := roots[0], roots[1]
	if a.StoreRef.Serial == b.StoreRef.Serial {
		bad("the two root.json files name one card")
	}
	if a.X509SPKISHA256 == b.X509SPKISHA256 || !p.CompanyBirth.CertificateOnly && a.OpenPGPFingerprint == b.OpenPGPFingerprint {
		bad("one key is named by two labels")
	}

	ck.companyRevocations(rec, roots, bad)
	ck.companySignatures(rec, roots, bad)
	ck.companySealed(plan, rec.Artifacts, true, bad)
	if err := ck.companyBirths(folder, p, rec, roots, bad); err != nil {
		return err
	}
	if err := ck.companyTakenPair(folder, p.CompanyBirth, rec, bad); err != nil {
		return err
	}
	return ck.companySet(rec, roots, bad)
}

// listedBytes is the bytes of a listed file, or nil when the file is not the listed one, which its own finding says.
func (ck *checker) listedBytes(a files.FileRef) ([]byte, error) {
	data, st, err := ck.rd.read(a.Path)
	if err != nil || st.kind != standOK || files.Digest(data) != a.SHA256 {
		return nil, err
	}
	return data, nil
}

// noteCompanyKey keeps the keys of a label for the signatures, and refuses a key that another label has.
func (ck *checker) noteCompanyKey(label string, k companyKey, bad func(string, ...any)) {
	// A label has one root.json, so two records cannot give one label two keys that both are read.
	for _, other := range slices.Sorted(maps.Keys(ck.companyKeys)) {
		if o := ck.companyKeys[other]; other != label && (o.pin == k.pin || k.print != "" && o.print == k.print) {
			bad("one key is named by two labels: %s and %s", other, label)
			return
		}
	}
	if ck.companyKeys == nil {
		ck.companyKeys = map[string]companyKey{}
	}
	ck.companyKeys[label] = k
	if ck.makers == nil {
		ck.makers = map[string]map[string]bool{}
	}
	if ck.makers[label] == nil {
		ck.makers[label] = map[string]bool{}
	}
	ck.makers[label][ck.recs[len(ck.recs)-1].digest] = true
}

// companyRevocations holds the list revocations of the record to the digests of the two root.json files.
func (ck *checker) companyRevocations(rec *files.Record, roots []*files.RootJSON, bad func(string, ...any)) {
	for _, r := range roots {
		for _, want := range []files.RevocationEntry{
			{Label: r.Label, Reason: files.ReasonCompromised, SHA256: r.Revocations[files.ReasonCompromised]},
			{Label: r.Label, Reason: files.ReasonSuperseded, SHA256: r.Revocations[files.ReasonSuperseded]},
			{Label: r.Label, Reason: files.ReasonRootRemoval, SHA256: r.RemovalSHA256},
		} {
			if r.CertificateOnly && want.Reason != files.ReasonRootRemoval {
				continue // it has no OpenPGP primary that could be revoked
			}
			if !slices.Contains(rec.Revocations, want) {
				bad("its revocations have not the %s of %s, a revocation or removal authorisation, as its root.json names it", want.Reason, r.Label)
			}
		}
	}
}

// companySignatures holds the signatures to those of a birth: each key of each label, and one root list. Who made
// each of them is judged with the journal of signatures (signers.go).
func (ck *checker) companySignatures(rec *files.Record, roots []*files.RootJSON, bad func(string, ...any)) {
	want := map[string]int{"root-list": 1}
	for _, r := range roots {
		for _, k := range []string{"root-certificate", "root-removal"} {
			want[r.Label+" "+k]++
		}
		if r.CertificateOnly {
			continue
		}
		want[r.Label+" primary-self-signature"]++
		for _, reason := range []string{files.ReasonCompromised, files.ReasonSuperseded} {
			want[r.Label+" primary-revocation "+reason]++
		}
	}
	for _, e := range rec.Signatures {
		m, _ := e.(map[string]any)
		label, _ := files.SignerLabel(e)
		kind, _ := m["kind"].(string)
		name := label + " " + kind
		i := slices.IndexFunc(roots, func(r *files.RootJSON) bool { return r.Label == label })
		switch {
		case i < 0:
		case kind == "root-list":
			name = kind
		case kind == "primary-revocation":
			reason, _ := m["reason"].(string)
			name += " " + reason
			if d, _ := m["signature_sha256"].(string); d != roots[i].Revocations[reason] {
				bad("the revocation signature %s of %s is not the one that its root.json names", reason, label)
			}
		}
		want[name]--
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if want[name] != 0 {
			bad("its signatures are not those of a birth: %q is missing, extra or more than once", name)
		}
	}
}

// companySealed holds the sealed files of a record to the cards of the plan of a birth: one for each card when the
// birth was completed, and at most one for each when it was closed.
func (ck *checker) companySealed(plan []files.CompanyKeyPlan, artifacts []files.FileRef, completed bool, bad func(string, ...any)) {
	var cards []string
	for _, a := range artifacts {
		if !strings.HasPrefix(a.Path, sealedPrefix) {
			continue
		}
		i := slices.IndexFunc(plan, func(k files.CompanyKeyPlan) bool { return files.SealedCardFits(a, k.Card) })
		if i < 0 || slices.Contains(cards, plan[i].Card) {
			bad("it lists a sealed file that is not the one of a card of the birth: %q", a.Path)
			continue
		}
		cards = append(cards, plan[i].Card)
	}
	if completed && len(cards) != len(plan) {
		bad("it does not list the sealed file of each of the two cards")
	}
}

// companyBirths holds the journal of births to the keys that the plan makes: those of the two labels of a birth, or
// those of an added root key. roots are their root.json files, in the order of the plan.
func (ck *checker) companyBirths(folder string, p *files.Plan, rec *files.Record, roots []*files.RootJSON, bad func(string, ...any)) error {
	plan := companyCeremonyOfPlan(p).companyKeysOf(p)
	data, err := ck.listedBytes(files.FileRef{Path: "history/" + folder + "/" + files.BirthsFile, SHA256: rec.BirthsSHA256})
	if err != nil || data == nil {
		return err
	}
	var lines []*files.BirthLine
	digests := map[string]string{} // label and purpose -> the digest of the key
	keys := map[string]bool{}
	for i, raw := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		l, lerr := files.ReadBirthLine(raw)
		if lerr != nil {
			bad("line %d of its journal of births cannot be read: %s", i+1, lerr)
			return nil
		}
		lines = append(lines, l)
		if l.Purpose == files.PurposeRecoveryProven || l.Purpose == files.PurposeHalfBornDeleted {
			continue // held below: with the line of the key, and with the plan
		}
		name := l.Label + " " + l.Purpose
		if digests[name] != "" || keys[l.PublicKeySHA256] {
			bad("line %d of its journal of births names a key or a purpose a second time", i+1)
		}
		digests[name], keys[l.PublicKeySHA256] = l.PublicKeySHA256, true
	}
	lines = companyDeleted(plan, lines, bad)
	if err := files.CheckCompanyProven(p, rec, lines); err != nil {
		bad("%s", err)
	}
	proven, born := 0, 0
	for i, r := range roots {
		if digests[r.Label+" "+port.PurposeX509Root] != r.X509SPKISHA256 {
			bad("the journal of births has not the X.509 key that the root.json of %s pins", r.Label)
		}
		born++
		if !r.CertificateOnly {
			born++
			if digests[r.Label+" "+port.PurposeOpenPGPPrimary] == "" {
				bad("the journal of births has no OpenPGP primary of %s", r.Label)
			}
		}
		if plan[i].Slots.BackupRecovery == "" {
			continue
		}
		born, proven = born+1, proven+1
		if err := ck.companyPair(rec, r, digests[r.Label+" "+port.PurposeBackupRecovery], bad); err != nil {
			return err
		}
		path := "roots/" + r.Label + "/recovery.pub.pem"
		n := slices.IndexFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == path })
		if n < 0 {
			continue // said above
		}
		file, err := ck.listedBytes(rec.Artifacts[n])
		if err != nil {
			return err
		}
		block, _ := pem.Decode(file)
		var sum string
		if block != nil {
			d := sha256.Sum256(block.Bytes)
			sum = hex.EncodeToString(d[:])
		}
		if file != nil && digests[r.Label+" "+port.PurposeBackupRecovery] != sum {
			bad("the recovery file of %s is not the key that the journal of births names", r.Label)
		}
	}
	if err := ck.softwarePairRecord(rec, files.SoftwarePairPath(plan[0].Label), bad); err != nil {
		return err
	}
	if len(digests) != born || len(lines) != born+proven {
		bad("its journal of births does not hold exactly the lines of the keys of the plan")
	}
	return nil
}

// companyPair holds the public halves of a recovery pair, of a version that this program reads, and the attestation
// of the P-384 key to the key that the journal of births names, which is the one of recovery.pub.pem. A file that the
// record does not list is said by the reader of records.
func (ck *checker) companyPair(rec *files.Record, r *files.RootJSON, digest string, bad func(string, ...any)) error {
	listed := func(path string) ([]byte, error) {
		n := slices.IndexFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == path })
		if n < 0 {
			return nil, nil
		}
		return ck.listedBytes(rec.Artifacts[n])
	}
	data, err := listed(files.RecoveryPairPath(r.Label))
	if err != nil {
		return err
	}
	if data != nil {
		var point *ecdsa.PublicKey
		pair, perr := recoverypair.ParsePair(data)
		if perr == nil {
			point, perr = ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pair.P384)
		}
		var der []byte
		if perr == nil {
			der, perr = x509.MarshalPKIXPublicKey(point)
		}
		switch {
		case perr != nil:
			bad("the recovery-pair.json of %s cannot be read: %s", r.Label, perr)
		case spkiDigest(der) != digest:
			bad("the recovery-pair.json of %s does not hold the key of its recovery.pub.pem, which the journal of births names", r.Label)
		}
	}
	slots := files.RootCardSlots(r.StoreRef.Row)
	if len(slots) < 4 {
		return nil
	}
	file, err := listed("roots/" + r.Label + "/attestation/slot-" + slots[3] + ".pem")
	if err != nil || file == nil {
		return err
	}
	var spki []byte
	if block, _ := pem.Decode(file); block != nil {
		if cert, cerr := x509.ParseCertificate(block.Bytes); cerr == nil {
			spki = cert.RawSubjectPublicKeyInfo
		}
	}
	if spki == nil || spkiDigest(spki) != digest {
		bad("the attestation of the recovery key of %s is not of the key of its pair", r.Label)
	}
	return nil
}

// softwarePairRecord holds the public halves of the pair in software, when the record lists them, to their form. Both
// private halves are in the file outside the bundle, so no key of the bundle is compared with them.
func (ck *checker) softwarePairRecord(rec *files.Record, path string, bad func(string, ...any)) error {
	n := slices.IndexFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == path })
	if n < 0 {
		return nil // the reader of records holds it to the recovery files
	}
	data, err := ck.listedBytes(rec.Artifacts[n])
	if err != nil || data == nil {
		return err
	}
	if _, err := recoverypair.ParsePair(data); err != nil {
		bad("%s cannot be read: %s", path, err)
	}
	return nil
}

// companyTakenPair holds a birth that takes over a pair in software to the ritueel.yaml of its ceremony: that file
// names a pair exactly when the plan writes no file of one, and the public halves that the record lists are of the pair
// with that label. A copy that names none, in a birth that made its pair, is judged by nothing here.
func (ck *checker) companyTakenPair(folder string, b *files.CompanyBirthPlan, rec *files.Record, bad func(string, ...any)) error {
	label := ""
	if i := slices.IndexFunc(rec.Wanted, func(w files.FileRef) bool { return w.Path == wanted.SettingsPath }); i >= 0 {
		path := "history/" + folder + "/" + files.WantedDir + "/" + wanted.SettingsPath
		data, err := ck.listedBytes(files.FileRef{Path: path, SHA256: rec.Wanted[i].SHA256})
		if err != nil {
			return err
		}
		if data == nil {
			return nil // the finding of the wanted copy says it
		}
		// a copy that the reader refuses names no pair
		if s, err := wanted.ParseSettings(path, data); err == nil {
			label = s.SoftwarePair()
		}
	}
	switch takes := b.TakesSoftwarePair(); {
	case label == "" && !takes:
		return nil
	case label == "":
		bad("its plan writes no file of the backup recovery pair in software, and ritueel.yaml of the ceremony names no pair to take over")
		return nil
	case !takes:
		bad("ritueel.yaml of the ceremony names a pair in software to take over, and the plan writes %s, so it made its own", files.SoftwarePairFile)
		return nil
	}
	n := slices.IndexFunc(rec.Artifacts, func(a files.FileRef) bool { return a.Path == b.SoftwarePairPath() })
	if n < 0 {
		return nil // the reader of records holds it to the recovery files
	}
	data, err := ck.listedBytes(rec.Artifacts[n])
	if err != nil || data == nil {
		return err
	}
	if pair, perr := recoverypair.ParsePair(data); perr == nil && pair.Label() != label {
		bad("%s is not the pair with the label that ritueel.yaml of the ceremony names", b.SoftwarePairPath())
	}
	return nil
}

// spkiDigest is the SHA-256 of a public key's SPKI, as the journal of births writes it.
func spkiDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// companyDeleted takes the lines of the deletes of half-born keys out of the journal of births and holds them to the
// plan, by the rule of a birth of main keys: each is the delete of a key that the plan lists, once, and a key whose
// digest the plan names has its line. It returns the other lines.
func companyDeleted(plan []files.CompanyKeyPlan, lines []*files.BirthLine, bad func(string, ...any)) []*files.BirthLine {
	type doomed struct{ label, place, digest string }
	var want []doomed
	for _, k := range plan {
		h, slots := k.HalfBorn, files.RootCardSlots(k.Row)
		if h == nil || len(slots) < 4 {
			continue
		}
		for _, d := range []struct {
			slot string
			key  *files.HalfBornKey
		}{{slots[0], h.X509Root}, {slots[1], h.OpenPGPPrimary}, {slots[3], h.BackupRecovery}} {
			if d.key != nil {
				want = append(want, doomed{k.Label, k.Serial + "/" + d.slot, d.key.PublicKeySHA256})
			}
		}
	}
	seen := make([]bool, len(want))
	var others []*files.BirthLine
	for _, l := range lines {
		if l.Purpose != files.PurposeHalfBornDeleted {
			others = append(others, l)
			continue
		}
		i := slices.IndexFunc(want, func(d doomed) bool { return d.label == l.Label && d.place == l.Place })
		if i < 0 || seen[i] || l.Store != files.StorePIV || want[i].digest != "" && want[i].digest != l.PublicKeySHA256 {
			bad("its journal of births holds a line of a delete that the plan does not list")
			continue
		}
		seen[i] = true
	}
	for i, d := range want {
		if d.digest != "" && !seen[i] {
			bad("its journal of births has no line for the delete of a key of %s that the plan lists", d.label)
		}
	}
	return others
}

// companySet holds the root list of the trust set of a birth to its number and to the two root.json files. The
// reader of records holds the record to the four files of one set, and the anchor is judged with that of every set.
func (ck *checker) companySet(rec *files.Record, roots []*files.RootJSON, bad func(string, ...any)) error {
	var name string
	for _, a := range rec.Artifacts {
		if set, ok := trustSetOf(a.Path); ok {
			name = set
		}
	}
	if name == "" {
		return nil
	}
	st, err := ck.rd.digest("trust/" + name + "/root-list.json")
	if err != nil || st.anchor == nil || st.anchor.problem != "" {
		return err // the anchor check says it
	}
	list := st.anchor
	if !list.hasSequence || list.sequence != rec.TrustSequence {
		bad("the sequence of its root list is not its trust_sequence")
	}
	for _, r := range roots {
		if r.CertificateOnly {
			if !slices.ContainsFunc(list.keys, func(k rootKey) bool {
				return k.label == r.Label && k.hasPin && !k.hasFP && hex.EncodeToString(k.pin[:]) == r.X509SPKISHA256
			}) {
				bad("its root list does not hold the pin alone of the root.json of %s, which is a certificate root", r.Label)
			}
			continue
		}
		if !slices.ContainsFunc(list.keys, func(k rootKey) bool {
			return k.label == r.Label && k.hasPin && k.hasFP && hex.EncodeToString(k.pin[:]) == r.X509SPKISHA256 && hex.EncodeToString(k.fp[:]) == r.OpenPGPFingerprint
		}) {
			bad("its root list does not hold the pin and the fingerprint of the root.json of %s", r.Label)
		}
	}
	if len(list.keys) != len(roots) {
		bad("its root list holds another number of keys than the birth made")
	}
	return nil
}

// companyOutside looks for the files of the births that are kept apart from the bundle, by their names, in the folder
// of the bundle, in the folder of each label and in its attestation folder (record 0007, rule 23). The names of a
// closed birth are known only from a root.json that stands: without it they are not looked for.
func (ck *checker) companyOutside() error {
	keys := map[string]companyKey{} // by label
	maps.Copy(keys, ck.companyKeys)
	labels := slices.Collect(maps.Keys(keys))
	for _, c := range slices.Sorted(maps.Keys(ck.closedAttempts)) {
		cp, err := ck.planOfClosed(c, ck.closedAttempts[c])
		if err != nil {
			return err
		}
		if cp.why != "" {
			continue
		}
		closed := make([]string, 0, len(cp.companyKeys)+1)
		for _, k := range cp.companyKeys {
			closed = append(closed, k.Label)
		}
		if cp.cloud != nil {
			closed = append(closed, cp.cloud.Label)
		}
		labels = append(labels, closed...)
		for _, label := range closed {
			data, st, err := ck.rd.read("roots/" + label + "/" + files.RootJSONFile)
			if err != nil {
				return err
			}
			if st.kind != standOK {
				continue
			}
			if r, rerr := files.ReadRootJSON(data); rerr == nil && (r.CompanyOnCard() || r.CompanyInCloud()) && r.Label == label {
				keys[label] = companyKey{pin: r.X509SPKISHA256, print: r.OpenPGPFingerprint}
			}
		}
	}
	slices.Sort(labels)
	folders := []string{""}
	for _, l := range slices.Compact(labels) {
		folders = append(folders, "roots/"+l+"/", "roots/"+l+"/attestation/")
	}
	for _, label := range slices.Sorted(maps.Keys(keys)) {
		k := keys[label]
		names := []string{k.pin + ".removal.jws"}
		if k.print != "" {
			names = append(names, k.print+".compromised.asc", k.print+".superseded.asc")
		}
		for _, name := range names {
			for _, dir := range folders {
				_, st, err := ck.rd.read(dir + name)
				if err != nil {
					return err
				}
				if st.kind != standMissing {
					ck.col.add(FileUnlisted, dir+name, "it is revocation material, which is never kept in a bundle: the record holds its digest only (record 0007, rule 23)")
				}
			}
		}
	}
	return nil
}

// closedCompanySets judges each listed set of a closed ceremony of a company's root. The set is not trust: it is held to
// the number that the plan names and to the names of the files of a set, and no more. Its root list has no place
// among the lists ([checker.placeLists]), and its number stays taken ([checker.trustSequence]).
func (ck *checker) closedCompanySets() error {
	for _, name := range slices.Sorted(maps.Keys(ck.closedPaths)) {
		cp, ok, err := ck.closedCompanySet(name)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		set := "trust/" + name
		if n, numbered := trustNumberFrom1(name); !numbered || n != cp.sequence {
			ck.col.add(RecordInvalid, set, "a closing record lists it, and its trust number is not the one that the plan of the closed ceremony names")
		}
		for _, p := range ck.closedPaths[name] {
			if !slices.Contains(cp.companySet, strings.TrimPrefix(p, set+"/")) {
				ck.col.add(RecordInvalid, p, "a closing record lists it, and the closed ceremony writes no file of this name")
			}
		}
		if ck.bornSets == nil {
			ck.bornSets = map[string]bool{}
		}
		ck.bornSets[name] = true
		if ck.deadSets == nil {
			ck.deadSets = map[string]bool{}
		}
		ck.deadSets[name] = true
	}
	return nil
}

// closedCompanySet reports whether the one closing record that lists the set closed a ceremony of a company's root.
func (ck *checker) closedCompanySet(name string) (closedPlan, bool, error) {
	l := ck.listed[name]
	if l == nil || l.closes == "" || l.conflict {
		return closedPlan{}, false, nil
	}
	cp, err := ck.planOfClosed(l.closes, l.attempt)
	return cp, err == nil && cp.why == "" && cp.company != nil, err
}
