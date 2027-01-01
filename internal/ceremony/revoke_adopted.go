package ceremony

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keyend"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the end of the adopted key: the main key that the person brought along (record 0007, rules 5 and 8;
// record 0008, rule 23). Its revocations were made at the adoption, and lie in the key directory of the adoption, sealed
// with its passphrase. Nothing is signed: revoke opens the one that is asked for, and not the key file.
//
// As compromised the key ends on any day, also when nothing is left to sign with. As superseded it ends in good order
// only: another key took its place, the day is over, and that key signs, signs in and encrypts.

// SupersededAdoptedWarning is [SupersededWarning] for the adopted key.
var SupersededAdoptedWarning = []string{
	"WARNING: this revocation carries the date of the adoption of the key. When the key has a newer self-signature, as after a renewal of its end date, " +
		"sqv 1.5.0 accepts the signatures of the key that are newer than that one.",
	"For a key that is lost or stolen, use compromised.",
}

// endDay is the day on which the adopted key, or the published key that a new pair replaced, may end as superseded, as the person reads it before the yes.
type endDay struct {
	// under is the label of the key that took its place, and recorded says the day that the birth of that key recorded.
	under, recorded string
	// on is the day that the root file gives in place of the recorded one, with the reason, and "" for none.
	on, reason string
}

// judgeEndDay holds the end as superseded of the key a, whose place another key took, to its conditions, and names all that are not met at once.
func judgeEndDay(fsys fsx.FS, st *personalstate.State, a *personalstate.MainKey, now time.Time) (*endDay, error) {
	const stolen = "When the key is lost or stolen, use --reason compromised: it works on any day and needs no other key"
	p := st.Published()
	switch {
	case p == nil:
		return nil, refused(keyend.TargetRequired, "key %s does not end as superseded: no key of this bundle takes its place. Make the new main keys with ritueel apply first. %s", a.Label, stolen)
	case p.Revoked:
		return nil, refused(keyend.TargetRequired, "key %s does not end as superseded: key %s, which took its place, is revoked, and no standby is left. %s", a.Label, p.Label, stolen)
	}
	r, err := st.RetirementAt(now)
	if err != nil {
		return nil, err
	}
	if r == nil || r.Label != a.Label {
		return nil, fmt.Errorf("the bundle gives no day for the end of key %s; nothing was written", a.Label)
	}
	d := &endDay{under: p.Label, recorded: fmt.Sprintf("%s, as the birth of its successor recorded it", p.OverlapUntil.Format(time.DateOnly))}
	if p.OverlapUntil.IsZero() {
		d.recorded = fmt.Sprintf("%s, six months after the birth of its successor, which recorded no day", timeText(r.OverlapEnds))
	}
	roots, err := wanted.ListRoots(fsys)
	if err != nil {
		return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
	}
	over := r.Over
	for _, root := range roots {
		entries := root.Keys()
		if old, ok := root.Replaced(); ok {
			entries = append(entries, old)
		}
		for _, k := range entries {
			// an entry of another key under the same label says nothing of this one; a born key has no fingerprint in the file
			if k.Label == a.Label && (k.Role == wanted.RoleAdopted) == (a.Role == personalstate.RoleAdopted) && (k.Fingerprint == "" || k.Fingerprint == a.Fingerprint) && !k.RetireOn.IsZero() {
				d.on, d.reason = k.RetireOn.String(), k.RetireReason
				over = !now.Before(k.RetireOn.Time().Add(24 * time.Hour))
			}
		}
	}
	var codes, words []string
	if !over {
		day := "its day is " + d.recorded
		if d.on != "" {
			day = "its day is " + d.on + ", as retire_on in the root file says in place of " + d.recorded
		}
		codes = append(codes, keyend.OverlapOpen)
		words = append(words, fmt.Sprintf("%s, and that day is not over. Wait until it is over, in UTC. To end the key earlier, write retire_on with a day that is over, "+
			"and retire_reason, at the entry of key %s in its file of want/roots%s, and run this command again", day, a.Label, entryBack(a)))
	}
	if len(r.Missing) > 0 {
		codes = append(codes, keyend.StillNeeded)
		words = append(words, fmt.Sprintf("key %s, which takes its place, has no live key to %s. ritueel status says what is due, and ritueel apply makes it",
			p.Label, strings.Join(r.Missing, ", and none to ")))
	}
	if len(codes) > 0 {
		return nil, &RefusedError{Reasons: codes, Msg: fmt.Sprintf("key %s does not end as superseded yet: %s. %s; nothing was written", a.Label, strings.Join(words, ". Also, "), stolen)}
	}
	return d, nil
}

// JudgeAdoptedEnd says why the adopted key of the bundle cannot end now for the reason, and nil when it can. It asks for
// no passphrase and writes nothing, so a person can be told before anything is asked of them. [Revoke] judges it again.
func JudgeAdoptedEnd(ctx context.Context, fsys fsx.FS, reason openpgp.Reason, at time.Time) error {
	insp, err := history.Inspect(ctx, fsys)
	if err != nil {
		return err
	}
	if len(insp.Unfinished) > 0 {
		return refused(ReasonAttemptOpen, "a ceremony attempt is open")
	}
	if insp.Report == nil || !insp.Report.Clean() || insp.State == nil {
		return refused(ReasonHistory, "the history of the bundle does not hold")
	}
	st, err := personalstate.ReadFrom(fsys, insp)
	if err != nil {
		return err
	}
	a := st.Adopted()
	switch {
	case SoftwareKey(st) || a == nil:
		return refused(ReasonNoBornKey, "the bundle holds no key that was brought along")
	case a.Revoked:
		return refused(ReasonKeyRevoked, "key %s is revoked already", a.Label)
	case reason.Text != openpgp.Superseded.Text:
		return nil
	}
	_, err = judgeEndDay(fsys, st, at)
	return err
}

// openRevocationStore is the key store of a run that was given no other.
func openRevocationStore(keyDir, bundleDir string, src software.PassphraseSource) (RevocationStore, error) {
	st, err := software.Open(software.Config{KeyDir: keyDir, BundleDir: bundleDir, Mode: software.ModePassphrase, Passphrases: src})
	if err != nil {
		return nil, restoreBackend(err)
	}
	return st, nil
}

// storedRevocation reads the revocation of the adopted key from the key directory of the adoption, with the passphrase of
// the person, and gives its packet. It writes nothing there.
func storedRevocation(ctx context.Context, in RevokeIn, label string) (packet []byte, err error) {
	if in.Passphrases == nil {
		return nil, errors.New("revoke of the adopted key needs a source of its passphrase, and is not built in this program; nothing was written")
	}
	if err := CheckRevocationKeyDir(in.KeyDir, in.BundleDir, label, in.Reason.Text); err != nil {
		return nil, plainBackend(err)
	}
	sess, err := software.NewSession(in.Passphrases, software.ZeroIsRemembered)
	if err != nil {
		return nil, ownErr(err, "the session of passphrases cannot be made; nothing was written")
	}
	defer func() { _ = sess.Close() }()
	open := in.OpenStore
	if open == nil {
		open = openRevocationStore
	}
	var st RevocationStore
	if err := guardAdopt(func() (e error) { st, e = open(in.KeyDir, in.BundleDir, sess); return e }); err != nil {
		return nil, plainBackend(err)
	}
	if isNilValue(st) {
		return nil, ownf("the key store was not opened; nothing was written")
	}
	defer func() { _ = st.Close() }()

	out := in.Env.Out
	out.Err("the revocation of key %s was made at its adoption and is in the key directory; the passphrase of the adoption opens it", label)
	out.Err("this ends nothing yet: ritueel shows what it would do and asks for a yes first")
	const what = "the passphrase of the revocation file"
	tries := 1
	if in.PassphrasesAgain {
		tries = maxPassphraseTries
	}
	for i := 1; ; i++ {
		err := guardAdopt(func() (e error) { packet, e = st.ReadRevocation(ctx, label, in.Reason.Text); return e })
		if err == nil {
			return packet, nil
		}
		var said string
		switch {
		case errors.Is(err, software.ErrWrongPassphrase):
			said = "that passphrase did not open the revocation file"
		case classifyEntry(err) == entryRule:
			said = "that passphrase is not accepted: " + ruleWords(err)
		default:
			return nil, changeKeyError(what, "the revocation file "+adoptedRevocationFile(label, in.Reason.Text), err)
		}
		if ferr := sess.Forget(software.KeyFile); ferr != nil {
			return nil, ferr
		}
		if i >= tries {
			return nil, &BackendError{Reasons: []string{ReasonWrongPassphrase}, Msg: said + ", or the file is damaged; nothing was written, and the key directory is as it was"}
		}
		out.Err("%s; %s left", said, plural(int64(tries-i), "try", "tries"))
	}
}

// adoptedRevocation judges the stored revocation of the adopted key k. packet keeps what was read, so that the second
// judgement of a run asks for no passphrase again.
func adoptedRevocation(ctx context.Context, in RevokeIn, k personalstate.MainKey, packet *[]byte) (*openpgp.KeyRevocationFile, error) {
	digest := k.Revocations[in.Reason.Text]
	if digest == "" {
		made := make([]string, 0, len(k.Revocations))
		for reason := range k.Revocations {
			made = append(made, reason)
		}
		slices.Sort(made)
		return nil, refused(ReasonRevocationReason, "the adoption of key %s made no revocation as %s; it made: %s", k.Label, in.Reason.Text, jsonset.EscapeExact(strings.Join(made, ", ")))
	}
	if *packet == nil {
		b, err := storedRevocation(ctx, in, k.Label)
		if err != nil {
			return nil, err
		}
		*packet = b
	}
	r, err := openpgp.ReadStoredKeyRevocation(*packet)
	switch {
	case err != nil:
		return nil, refused(ReasonRevocationFile, "the file %s of the key directory does not hold a revocation of a key as an adoption makes it", adoptedRevocationFile(k.Label, in.Reason.Text))
	case r.Issuer() != k.Fingerprint:
		return nil, refused(ReasonRevocationOtherKey, "the key directory holds a revocation of another key than key %s: give the key directory of its adoption", k.Label)
	case r.Reason() != in.Reason:
		return nil, refused(ReasonRevocationReason, "the file %s of the key directory holds another reason than its name says", adoptedRevocationFile(k.Label, in.Reason.Text))
	}
	if _, err := openpgp.MergeKeyRevocation(k.Certificate, r, in.Reason); err != nil {
		return nil, refused(ReasonRevocationFile, "the revocation in the key directory does not verify with key %s", k.Label)
	}
	if r.SHA256() != digest {
		return nil, refused(ReasonRevocationNotOfBirth, "the revocation in the key directory is not the %s revocation that the adoption of key %s in this bundle made: its digest is not the one in the root.json of the key. "+
			"Give the key directory of this adoption", in.Reason.Text, k.Label)
	}
	return r, nil
}

// ended reports whether the key has an end that has passed at the time now.
func ended(k *personalstate.MainKey, now time.Time) bool { return k.HasEnd && !k.End.After(now) }

// describeAdopted says what the end of the adopted key does, before the confirmation.
func (p *revocation) describeAdopted(out *Console, reason openpgp.Reason, now time.Time) {
	k := p.key
	superseded := reason == openpgp.Superseded
	out.Err("this is the main key that you brought along")
	out.Err("THIS CANNOT BE TAKEN BACK: a revoked main key stays revoked for ever")
	p.sayDay(out)
	// Only the published key signs. It is a standby that took over when the one before it is revoked.
	if left := p.st.Published(); left == nil || left.Revoked {
		out.Err("WARNING: nothing is left to sign with. After this no main key of this bundle is valid, and nothing can be made under any of them.")
	} else {
		out.Err("the published key stays key %s, fingerprint %s; no standby takes over", left.Label, left.Fingerprint)
		if ended(left, now) {
			out.Err("WARNING: nothing is left to sign with now. Key %s, the published key, ended on %s. It is valid again only with a later end, which its own root card must sign.", left.Label, left.End.UTC().Format(time.DateOnly))
		}
	}
	out.Err("what stops being valid, for programs that read the revocation:")
	out.Err("  the certificate of key %s, and what key %s certified%s", k.Label, k.Label, p.certifiedOthers())
	for _, s := range k.Subkeys {
		if !s.Revoked {
			out.Err("  subkey %s (%s)", s.Fingerprint, strings.Join(s.Capabilities, ", "))
		}
	}
	for _, d := range k.Delegations {
		out.Err("  the binding of %s under key %s", jsonset.Escape(d), k.Label)
	}
	out.Err("old signatures of key %s and its subkeys:", k.Label)
	out.Err("  GnuPG (gpg and gpgv 2.4.9) shows each of them, older ones too, as made by a revoked key")
	if superseded {
		out.Err("  Sequoia (sqv 1.5.0) still accepts those that are older than the adoption of the key, and refuses the newer ones; see the warning below")
	} else {
		out.Err("  Sequoia (sqv 1.5.0) refuses all of them")
	}
	out.Err("  old Git commits and releases stay as they are. The public key still holds what they are checked with, and the check shows a revoked key")
	out.Err("mail:")
	out.Err("  gpg writes no new mail to key %s; people need your new public key", k.Label)
	out.Err("  old mail is still opened by the keys that open it now: on your old cards, in your GnuPG or an exported file, or in a backup in the bundle. Keep them")
	out.Err("  the key directory opens no old mail: it holds the main key and no key for mail")
	afterwards := ". ritueel keys publish sends the ended public key afterwards"
	if p.st.Test {
		afterwards = ""
	}
	out.Err("this command sends nothing: it writes the bundle only%s", afterwards)
	if superseded {
		for _, w := range SupersededAdoptedWarning {
			out.Err("%s", w)
		}
	}
}

// certifiedOthers names the born keys that lose the certification of the adopted key.
func (p *revocation) certifiedOthers() string {
	var born []string
	for _, k := range p.st.MainKeys {
		if k.Role != personalstate.RoleAdopted {
			born = append(born, k.Label)
		}
	}
	if len(born) == 0 {
		return ""
	}
	return ": key " + strings.Join(born, " and key ") + " too. Whoever trusts it through this key only has to compare its fingerprint again"
}

// nextStepsAdopted says what the person does after the end of the adopted key k. It is said after the record, and again
// by a run for a key that is revoked already.
func nextStepsAdopted(out *Console, st *personalstate.State, k personalstate.MainKey, now time.Time) {
	step := sayPublishStep(out, st, k)
	if !st.Test {
		out.Err("  is an older copy on another server? ritueel keys publish --find-older looks for it, and ritueel keys publish --add-server SERVER puts that server on your list before you send")
		out.Err("  by hand it is the file %s/%s%s", st.SetDir, k.Fingerprint, personalset.ArmouredExt)
	}
	out.Err("%d. run ritueel status, which shows what is due", step)
	due := st.DueUnderPublished(now)
	if due == nil {
		out.Err("no main key of this bundle is valid now: nothing can be signed, certified or made under any of them")
		out.Err("new main keys need a new bundle folder, where the published key has replaces: %s. Keep this folder: it holds the ended public key and the history", wanted.ReplacesNone)
	} else {
		out.Err("the published key is key %s, fingerprint %s", st.Published().Label, st.Published().Fingerprint)
		if ended(st.Published(), now) {
			out.Err("  it ended on %s: it needs a later end before it signs anything else", st.Published().End.UTC().Format(time.DateOnly))
		}
		if len(due.Capabilities) > 0 || due.Encryption {
			out.Err("%d. make what is due under key %s, which has no key for that work now, with ritueel apply", step+1, due.Label)
			sayDue(out, due)
		}
		if due.Standby {
			out.Err("due: a new standby key behind key %s", due.Label)
		}
		out.Err("leave the entry of key %s in the root file: the bundle still holds the key, as an ended one", k.Label)
	}
	out.Err("to read old mail, keep the old day-to-day cards of key %s, and its encryption key where you have it: in your GnuPG, in an exported file, or in a backup in the bundle. The key directory holds no key for mail", k.Label)
}

// sayDue says what the published key still has to get.
func sayDue(out *Console, due *personalstate.Due) {
	if len(due.Capabilities) > 0 {
		out.Err("  due under key %s: a live subkey to %s", due.Label, strings.Join(due.Capabilities, ", "))
	}
	for _, d := range due.Delegations {
		out.Err("  to bind again, under a new name: %s", jsonset.Escape(d))
	}
}
