package ceremony

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
)

// companyWords returns the plan of the birth of a company's root in words, one string a line, printable ASCII: the ceremony; what it does; what to
// have ready; each card and its keys; the order of the cards; the signatures; the touches; what a stop leaves; what it writes; what is lost with the
// files that go outside the bundle; what it leaves out; the files; and last the plan digest. The words are Proposed.
func (p *PlanOut) companyWords() []string {
	b, esc := p.CompanyBirth, jsonset.EscapeExact
	if len(b.Keys) != 2 {
		return []string{"plan digest " + esc(p.SHA256)}
	}
	first, second := b.Keys[0], b.Keys[1]
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("makes the company's root on two root cards: the keys %s and %s, in row %d of each card", esc(first.Label), esc(second.Label), first.Row),
	}
	if b.CertificateOnly {
		lines = append(lines, "a certificate root only (certificate_only in ritueel.yaml): no GPG release key is made, now or later")
	}
	if b.Test {
		lines = append(lines, companyTestNote)
	} else {
		lines = append(lines, companyRealNote,
			"a real root is made once: a second birth gives other keys and fingerprints, and every host must then take them anew")
	}
	takes, label := b.TakesSoftwarePair(), esc(p.pairLabel)
	if p.pairLabel == "" {
		label = "that software_recovery_pair of ritueel.yaml names"
	}
	flags := "--revocation-dir"
	if takes {
		flags = "--revocation-dir and --recovery-software"
		lines = append(lines,
			"takes over the backup recovery pair in software with the label "+label+", which was made before: this birth makes no new one, "+
				"and it writes, copies and changes no file of it")
	}
	signed := fmt.Sprintf("signed into the certificates and keys: the company's name %s and the release address %s", jsonset.Escape(b.Name), jsonset.Escape(b.ReleaseAddress))
	compare := "you compare the fingerprints, "
	if b.CertificateOnly {
		signed, compare = "signed into the certificates: the company's name "+jsonset.Escape(b.Name), "you compare the SHA-256 of the public keys, "
	}
	lines = append(lines, signed,
		"apply runs it at a terminal, with "+flags,
		"have ready:")
	for _, k := range b.Keys {
		lines = append(lines,
			fmt.Sprintf("  the root card %s, serial %s, row %d, with its PIN", esc(k.Card), esc(k.Serial), k.Row),
			companySecretsLine(k))
	}
	papers := ""
	if companyRecovery(b) {
		papers = "then you write and type back the papers; "
		lines = append(lines,
			fmt.Sprintf("  two sheets of paper for each recovery key and a pen, and about %d minutes for each key: you write each paper by hand, "+
				"two copies, and type both back", paperMinutes),
			"  a place for each copy: one copy of each paper goes to each of the two places where the cards are kept")
	}
	// A card that this bundle prepared has its secrets in a sealed file of the bundle, so there is no answer and no hand-over.
	own := len(b.Keys) > 0 && b.Keys[0].Sealed != nil
	perCard := "  a new passphrase for the sealed file of each card: one may serve both cards, and it is not a hand-over passphrase"
	after := "the factory PIN is never sent; the answer files are deleted by hand after the birth"
	if own {
		perCard = "  a new passphrase for the new sealed file of each card: one may serve both cards"
		after = "the factory PIN is never sent"
	}
	lines = append(lines, perCard)
	switch {
	case takes:
		lines = append(lines, "  your file of the backup recovery pair in software, for --recovery-software, and its passphrase from your paper: "+
			"it is asked once")
	case companyRecovery(b):
		lines = append(lines, "  a passphrase for the file of the backup recovery pair in software, not used elsewhere in this run: write it on paper, "+
			"never in the password manager that holds the file")
	}
	lines = append(lines,
		"  an empty folder outside the bundle for --revocation-dir",
		after)
	for _, k := range b.Keys {
		lines = append(lines, companyCardWords(k, timeText(p.Time), b.Ends)...)
	}
	a, z := esc(first.Card), esc(second.Card)
	lines = append(lines,
		"the order of the cards, with one card reader:",
		fmt.Sprintf("  1. put in %s: it is proven, and nothing is changed", a),
		fmt.Sprintf("  2. swap to %s: it is proven; %sboth sealed files are written; then its keys are born", z, papers),
		fmt.Sprintf("  3. swap to %s: its keys are born, %sand it signs", a, compare),
		fmt.Sprintf("  4. swap to %s: it signs, the root list last", z),
		"  with both cards plugged in there is no swap",
		fmt.Sprintf("signatures: %d; none can be fixed before the keys are born, so each is derived from a key made in this ceremony", len(p.CompanySignatures)))
	for _, s := range p.CompanySignatures {
		reason := ""
		if s.Reason != "" {
			reason = " (" + esc(s.Reason) + ")"
		}
		of := " of " + esc(s.Subject)
		if s.Subject == companyListSubject {
			of = " of both keys"
		}
		lines = append(lines, fmt.Sprintf("  %d: %s%s%s by key %s", s.N, esc(s.Kind), of, reason, esc(s.Key)))
	}
	// a delete of a slot that turns out to be empty, and a certificate that marks a slot already, take no touch
	most := func(keys ...files.CompanyKeyPlan) string {
		if slices.ContainsFunc(keys, func(k files.CompanyKeyPlan) bool { return k.HalfBorn != nil }) {
			return "at most "
		}
		return ""
	}
	lines = append(lines, fmt.Sprintf("touches: %s%d; a card blinks while it waits for your touch", most(b.Keys...), p.Touches))
	for _, k := range b.Keys {
		steps, signatures := companyCardTouches(k, p.CompanySignatures)
		lines = append(lines, fmt.Sprintf("  card %s: %s%d, of them %d to set up the keys (%s) and %d for signatures",
			esc(k.Card), most(k), steps+signatures, steps, jsonset.Escape(strings.Join(k.CardSteps, ", ")), signatures))
	}
	lines = append(lines, "a birth that stopped is never resumed: close it, and then plan the birth again")
	for _, k := range b.Keys {
		lines = append(lines, companyHalfBornWords(k)...)
	}
	for _, l := range b.LeftBehind {
		if slices.ContainsFunc(b.Keys, func(k files.CompanyKeyPlan) bool { return k.Serial == l.Serial }) {
			lines = append(lines, fmt.Sprintf("not deleted: slot %s of the card %s, serial %s, of the stopped birth history/%s, label %s",
				esc(l.Slot), esc(l.Card), esc(l.Serial), esc(l.Ceremony), esc(l.Label)),
				"  that birth shows no key: a key is there only if a sealed file was taken away since; another bundle may use that row now, so delete nothing there by hand")
			continue
		}
		lines = append(lines, fmt.Sprintf("not deleted: the key %s that the stopped birth history/%s may have left on the card %s, serial %s, slot %s",
			esc(l.Label), esc(l.Ceremony), esc(l.Card), esc(l.Serial), esc(l.Slot)),
			"  ritueel.yaml names that card no more; when it turns up, do not reset it: it may hold other root keys")
	}
	lines = append(lines, "writes into the bundle:")
	for _, w := range b.Writes {
		lines = append(lines, "  "+jsonset.Escape(w))
	}
	lines = append(lines, "writes these files to the folder outside the bundle, and to no other place:")
	for _, f := range b.OutsideFiles {
		lines = append(lines, "  "+jsonset.Escape(f))
	}
	switch {
	case takes:
		lines = append(lines, "  no file of the backup recovery pair in software: you have it already; the two lines below are of the files above")
	case companyRecovery(b):
		lines = append(lines, "  "+files.SoftwarePairFile+" is the backup recovery pair in software: keep it as the guide says, apart from its passphrase; "+
			"the two lines below are of the other files")
	}
	lost := "  if they are lost and a card or its PIN is lost too, you cannot revoke that key, nor take it out of the root list without its own signature"
	if b.CertificateOnly {
		lost = "  if they are lost and a card or its PIN is lost too, you cannot take that key out of the root list without its own signature"
	}
	lines = append(lines,
		"  keep two copies, apart from the cards; they cannot sign, and whoever has one can end a key",
		lost)
	return append(lines, p.leftAndWanted()...)
}

// companyCardWords are the keys that are born on the card of one label, with what is signed of them, the use and the rules of each slot, and what
// the card must be. made and ends are the times of the keys.
func companyCardWords(k files.CompanyKeyPlan, made, ends string) []string {
	esc := jsonset.EscapeExact
	rules := func(r files.CompanySlotRule) string {
		return "PIN " + esc(r.PINPolicy) + ", touch " + esc(r.TouchPolicy)
	}
	lines := []string{
		fmt.Sprintf("key %s: card %s, serial %s, row %d", esc(k.Label), esc(k.Card), esc(k.Serial), k.Row),
		"  certificate name: " + jsonset.Escape(k.CertificateName),
	}
	// a key of a certificate root has no OpenPGP primary
	pgp := k.Slots.OpenPGPPrimary != "" && k.Rules.OpenPGPPrimary != nil
	if pgp {
		lines = append(lines,
			"  user ID: "+jsonset.Escape(k.UserID),
			fmt.Sprintf("  made at %s, which fixes the fingerprint; the certificate and the primary end %s", esc(made), esc(ends)))
	} else {
		lines = append(lines, fmt.Sprintf("  made at %s; the certificate ends %s", esc(made), esc(ends)))
	}
	lines = append(lines, fmt.Sprintf("  slot %s: the X.509 root, ECDSA P-384, %s; it signs its certificate, its removal authorisation and root lists",
		esc(k.Slots.X509Root), rules(k.Rules.X509Root)))
	if pgp {
		lines = append(lines, fmt.Sprintf("  slot %s: the OpenPGP release primary, ECDSA P-384, %s; it signs itself and its revocations",
			esc(k.Slots.OpenPGPPrimary), rules(*k.Rules.OpenPGPPrimary)))
	}
	if k.Slots.BackupRecovery != "" && k.Rules.BackupRecovery != nil {
		lines = append(lines, fmt.Sprintf("  slot %s: the backup recovery key, ECDH P-384, %s; it signs nothing and is for an emergency only",
			esc(k.Slots.BackupRecovery), rules(*k.Rules.BackupRecovery)))
	}
	puk := "the answer"
	if k.Sealed != nil {
		puk = "the sealed file"
	}
	return append(lines,
		fmt.Sprintf("  the card needs %d tries left of its PIN, a PIN that you set, the slots of row %d empty, and firmware %s or later",
			k.Needs.PINTries, k.Row, esc(k.Needs.Firmware)),
		fmt.Sprintf("  OTP, the one-time password application, must be %s on the card", esc(k.Needs.OTP)),
		fmt.Sprintf("  the PUK of %s is %s on the card; a wrong PUK costs one of its tries", puk, esc(k.Needs.PUK)))
}

// companyHalfBornWords says of each key that a closed birth may have left on the card that the run deletes it first.
func companyHalfBornWords(k files.CompanyKeyPlan) []string {
	h, esc := k.HalfBorn, jsonset.EscapeExact
	if h == nil {
		return nil
	}
	var lines []string
	row := files.RootCardSlots(k.Row)
	for _, s := range []struct {
		slot string
		key  *files.HalfBornKey
	}{{k.Slots.X509Root, h.X509Root}, {path.Base(row[1]), h.OpenPGPPrimary}, {path.Base(row[3]), h.BackupRecovery}} {
		if s.key == nil {
			continue
		}
		public := "public key not read, so only the card can say which key it is"
		if s.key.PublicKeySHA256 != "" {
			public = "public key SHA-256 " + esc(s.key.PublicKeySHA256)
		}
		lines = append(lines, fmt.Sprintf("before the new keys: deletes the key %s that the stopped birth history/%s may have left on the card %s, serial %s, slot %s, %s",
			esc(s.key.Label), esc(s.key.Ceremony), esc(k.Card), esc(k.Serial), esc(s.slot), public),
			"  that key is lost for good; the run asks for a confirmation of its own before it deletes",
			"  a slot that holds no key is left as it is: no confirmation, no touch and no PIN")
	}
	return lines
}

// companySecretsLine names the file that holds the secrets of the card of a key, and the passphrase that opens it.
func companySecretsLine(k files.CompanyKeyPlan) string {
	if k.Sealed != nil {
		return "  its sealed file " + jsonset.EscapeExact(k.Sealed.Path) + " of this bundle and the passphrase of that file"
	}
	return fmt.Sprintf("  its answer %s and the hand-over passphrase of that answer", jsonset.EscapeExact(k.Answer.Path))
}
