package ceremony

import (
	"fmt"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
)

// encryptionWords returns the plan of a make in words, one string a line, printable ASCII: the ceremony; what is made, or which backup is finished; the
// extension of the key; the trust set; what the person must know of the key and of the passphrase of its backup; the signatures; what the ceremony does
// not do; what it writes and what to back up; what it leaves out; the files; the limit; and last the plan digest. The words are Proposed.
func (p *PlanOut) encryptionWords() []string {
	k, esc := p.EncryptionKey, jsonset.EscapeExact
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
	}
	if p.testKey() {
		lines = append(lines, TestKeyWords)
	}
	which := "the adopted key"
	if k.RootCard != nil {
		which = "the published key"
		lines = append(lines, rootCardSignsWords(k.Label, k.RootCard))
	}
	if f := k.Finishes; f == nil {
		lines = append(lines,
			fmt.Sprintf("makes the encryption key of generation %d: a new encryption subkey (%s) of %s %s of the bundle, fingerprint %s", k.Generation, jsonset.Escape(k.Algorithm), which, esc(k.Label), groupedFingerprint(k.Fingerprint)))
	} else {
		subkey, _, _ := files.ParseEncryptionKeyPath(f.Path) // the reader of the plan held the path to its form
		lines = append(lines,
			fmt.Sprintf("finishes the stopped make of the encryption key of generation %d, for %s %s of the bundle, fingerprint %s", k.Generation, which, esc(k.Label), groupedFingerprint(k.Fingerprint)),
			fmt.Sprintf("no new key is made: the subkey is %s, made %s", groupedFingerprint(subkey), esc(k.Created)),
			fmt.Sprintf("its backup is the file %s, digest %s", esc(f.Path), esc(prefixOf(f.SHA256))),
			"that file opens with the passphrase that you typed in the stopped run",
			"if it does not, it is damaged or it is not the file that you made: no signature is made then")
	}
	lines = append(lines, "the new subkey ends "+esc(k.Ends))
	if x := k.Extension; x != nil {
		ends := " ends before that"
		if k.RootCard != nil && p.keyEnded != "" {
			verb := " ends "
			if p.keyEnded <= timeText(p.Time) { // two times of one form
				verb = " ended "
			}
			ends = verb + esc(p.keyEnded) + ", which is before that"
		}
		lines = append(lines, which+ends+": this ceremony extends the key first, and it then ends "+esc(x.End))
		lines = append(lines, x.userIDWords()...)
		if k.RootCard != nil {
			lines = append(lines, extensionTouchesWords(p.BindSignatures))
		}
	} else {
		lines = append(lines, "this ceremony does not change the end of "+which)
	}
	if p.Plan != nil && p.Plan.TrustSequence != nil {
		lines = append(lines, fmt.Sprintf("follows trust set number %d, whose certificate has the digest %s, and writes trust set number %d", p.Plan.BaseSequence, esc(prefixOf(k.CertificateSHA256)), *p.Plan.TrustSequence))
	}
	lines = append(lines,
		"unlike a key that a card makes, this key can be copied: it is made in this program",
		"a backup of it is kept in the bundle",
		"whoever has the backup and its passphrase can read what is sent to you",
		"no card holds this key yet",
		"until a later apply has put it on a card, mail to it opens only with the backup",
		"do not import or publish the new certificate before that",
		"after the end date nobody can encrypt to this key; old mail stays readable")
	if k.RootCard != nil {
		lines = append(lines, "ritueel apply renews this key when that is due, from 4 months before its end")
	} else {
		lines = append(lines, "ritueel apply --key-dir DIR renews this key with your key file when that is due, from 4 months before its end")
	}
	if k.Finishes == nil {
		lines = append(lines,
			"a passphrase of its own locks the backup: you type it twice, at the terminal",
			backupPassphraseWords(k.RootCard),
			"write it down, apart from the bundle: without it this key never reaches a card",
			"the backup is written and opened with that passphrase before anything public is written")
	} else {
		lines = append(lines,
			"keep that passphrase written down, apart from the bundle: without it this key never reaches a card",
			"if you no longer have it, raise encryption_generation in the root file: a new key is made",
			"no card has the old one")
	}
	lines = append(lines,
		"senders use the newest encryption subkey of your certificate",
		"an encryption subkey that the key already had stays, and its secret stays where it is")
	lines = append(lines, fmt.Sprintf("signatures: %d; the last binds the subkey and is derived, so it has no digest yet", len(p.BindSignatures)))
	lines = append(lines, signatureWords(p.BindSignatures)...)
	stays := "every packet of the certificate stays as it is, and the new ones follow it; no user ID, no end and no revocation is changed"
	if k.Extension != nil {
		stays = "every packet of the certificate stays as it is, and the new ones are added to it; no user ID is added or retired, and no revocation is changed"
	}
	touches := "touches: 0; no card is used, and this ceremony puts the key on none"
	if k.RootCard != nil {
		touches = "touches: " + rootTouchWords(k.RootCard.Card, p.BindSignatures) + "; no day-to-day card is used, and this ceremony puts the key on none"
	}
	lines = append(lines, touches, stays+", and nothing is published")
	for _, w := range k.Writes {
		lines = append(lines, "writes "+esc(w))
	}
	if k.RootCard != nil {
		lines = append(lines, otherSetFilesWords)
	}
	if k.Finishes == nil {
		lines = append(lines, "after it, "+copyBundleWords+": the new file under "+files.SealedEncryptionDir+"/ is the only copy of the key; "+commitLaterWords)
	} else {
		lines = append(lines, "writes no new backup", "after it, "+keepBundleWords)
	}
	if len(p.LeavesOut) == 0 {
		lines = append(lines, "leaves out: nothing")
	}
	for _, l := range p.LeavesOut {
		lines = append(lines, fmt.Sprintf("leaves out %s: %s", esc(l.Object), jsonset.Escape(l.Reason)))
	}
	for _, w := range p.Wanted {
		lines = append(lines, fmt.Sprintf("wanted file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
	}
	return append(lines, "limit: "+p.changeLimit(k.RootCard), "plan digest "+esc(p.SHA256))
}

// backupPassphraseWords says which passphrase not to use for a new backup.
func backupPassphraseWords(signer *files.RootSigner) string {
	if signer != nil {
		return "do not use one that opens another file"
	}
	return "do not use the one of your key file"
}
