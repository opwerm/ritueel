package ceremony

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
)

// This file is the part of the run of a change that is of a signing key in the cloud key service. The order is that of record 0032, rule 4: the admin
// role makes the key and signs with it once, the key policy that names the signing role as the only signer replaces the first one, key and policy are
// read back, and only then the root card signs for the key.

// checkedCloudKey is the check of the signing key in the cloud key service, as the transcript names it.
const checkedCloudKey = "the signing key in the cloud key service, its key policy, its tags and its finished request"

// cloudKeyRun is what the run of a plan that binds a signing key in the cloud key service holds.
type cloudKeyRun struct {
	admin *cloudkms.SigningAdmin
	// session is the ARN of the session of the admin role.
	session string
	// read is what the record says of the key, once the key was read right before the main key signs.
	read *files.CloudSigningKey
	// fingerprint is that of its subkey, known with read.
	fingerprint string
}

// cloudKeyProgress is what the run knows of the key that it makes, for the words of a stop.
type cloudKeyProgress struct {
	// asked is true once the service was, or was about to be, asked for the key, and unknown when a key may stand whose name did not come back.
	asked, unknown bool
	arn            string
	// signs is true while a signature of the key may be made that no line lists.
	signs bool
}

// lookCloudKey looks at the session of the admin role before the person confirms anything.
func (r *run) lookCloudKey(p *changePrep) error {
	k := r.plan.CloudKey()
	if k == nil {
		return nil
	}
	admin, session, err := r.in.Env.signingAdmin(r.ctx, k)
	if err != nil {
		return err
	}
	p.cloud = &cloudKeyRun{admin: admin, session: session}
	return nil
}

// sameSession looks at the session again, since a person took time: one that has ended, or another one, opens no attempt.
func (c *cloudKeyRun) sameSession(ctx context.Context) error {
	if c == nil {
		return nil
	}
	session, err := c.admin.Session(ctx)
	if err != nil {
		return cloudRefusal(err)
	}
	if session != c.session {
		return &BackendError{Reasons: []string{string(cloudkms.CodeSession)}, Msg: "the session in the cloud key service is another one than before the confirmation; nothing was written"}
	}
	return nil
}

// makeCloudKey is the part of the cloud key service after the attempt: the key is made, or its finished request stands, and either way it is held to
// all checks of a request and to its birth right before the main key signs. It returns the birth and the lines of the journal of births.
func (r *run) makeCloudKey(prep *changePrep, trace Trace, m *changeMaker) (births []MadeBirth, lines [][]byte, err error) {
	c, bound := prep.cloud, prep.op.bound
	b, sub := prep.op.found.binds[0], r.plan.Bindings.Subkeys[0]
	in, err := r.in.Change.through(c.admin)
	if err != nil {
		return nil, nil, afterAttempt(err)
	}
	if b.makesCloudKey() {
		var born MadeBirth
		if born, lines, b.request, err = r.bearCloudKey(prep, trace, m); err != nil {
			return nil, nil, err
		}
		births = []MadeBirth{born}
		sub.Fingerprint = born.Fingerprint
	}
	planned, sig, params, recorded, err := planOneBinding(r.ctx, prep.op.found, b, in, prep.op.key, r.plan.Time)
	if err != nil {
		if births == nil {
			err = b.withWaysOut(err, r.plan.CloudKey())
		}
		return nil, nil, afterAttempt(err)
	}
	if planned != sub {
		return nil, nil, ownf("the request %s is not the request of the signing key of the plan", jsonset.EscapeExact(sub.Request))
	}
	if births != nil {
		if err := r.writeRequest(b.request); err != nil {
			return nil, nil, ownErr(err, "the request of the signing key was not written")
		}
		bound.born[0] = bornSubkey{params: params, fingerprint: planned.Fingerprint, tbs: sig.TBSSHA256, recorded: recorded}
		r.tell.done()
	} else {
		bound.requests[0] = recorded
	}
	arn, _ := recorded.Evidence["key_arn"].(string)
	policy, _ := recorded.Evidence["policy_sha256"].(string)
	c.read, c.fingerprint = &files.CloudSigningKey{RoleSession: c.session, KeyARN: arn, PolicySHA256: policy}, planned.Fingerprint
	r.console.Err("the signing key %s was read back: its key, its policy and its tags are those of the plan", jsonset.EscapeExact(arn))
	return births, lines, nil
}

// bearCloudKey makes the key and has it sign its back signature, each with its line in a journal, and returns the finished request, which no file holds yet.
func (r *run) bearCloudKey(prep *changePrep, trace Trace, m *changeMaker) (born MadeBirth, lines [][]byte, req *handoff.Request, err error) {
	w := &cloudKeyProgress{}
	r.wrote.cloud = w
	birth, sub, k := r.plan.CardBirths[0], r.plan.Bindings.Subkeys[0], r.plan.CloudKey()
	journal := keptJournal{trace.Births(), &lines}
	r.tell.begin(LineMakeSubkey, "")
	born = MadeBirth{Request: sub.Request, Label: birth.Label, Purpose: birth.Purpose, Store: birth.Store}
	line := func(step, place, digest string) error {
		at, err := r.in.Env.now()
		if err != nil {
			return err
		}
		l := files.BirthLine{At: timeText(at), Label: birth.Label, Purpose: birth.Purpose, Store: birth.Store, Place: place, Step: step, PublicKeySHA256: digest}
		raw, err := l.Canonical()
		if err != nil {
			return ownErr(err, "the line of the journal of births cannot be written")
		}
		if err := journal.Append(raw); err != nil {
			return ownErr(err, "the line of the journal of births was not written")
		}
		return nil
	}
	var own error // what failed here, and not in the service
	keep := func(err error) error { own = err; return err }
	r.console.Err("AWS KMS is asked for the signing key %s in the %s", jsonset.EscapeExact(sub.Delegation), k.KeyPlace())
	made, err := prep.cloud.admin.Birth(r.ctx, cloudkms.SigningMaking{
		Name: sub.Delegation, Tags: signingTags(prep.op.found.Key, r.plan.Time),
		Asks: func() error {
			if err := line(files.StepAsked, birth.Place, ""); err != nil {
				return keep(err)
			}
			w.asked = true
			return nil
		},
		Made: func(arn string) error {
			w.arn, born.Place = arn, arn
			r.console.Err("AWS KMS made the key %s", jsonset.EscapeExact(arn))
			return keep(line(files.StepMade, arn, ""))
		},
		Born: func(key crypto.Signer) error {
			public, ok := key.Public().(*ecdsa.PublicKey)
			if !ok {
				return keep(ownf("the new key is not a key of the profile"))
			}
			digest, err := spkiDigest(public)
			if err != nil {
				return keep(ownErr(err, "the public key of the new key cannot be written"))
			}
			if err := line("", w.arn, digest); err != nil {
				return keep(err)
			}
			born.PublicKeySHA256 = digest
			r.tell.done()
			req, born.Fingerprint, err = r.cloudBackSignature(prep, m, w, key, public)
			return keep(err)
		},
	})
	if err != nil {
		w.left(err)
		return born, nil, nil, cloudKeyStop(err, own)
	}
	if made.KeyARN != w.arn {
		return born, nil, nil, ownf("the key that was read back has another name than the one that was made")
	}
	r.console.Err("new signing key %s: fingerprint %s", jsonset.EscapeExact(sub.Delegation), born.Fingerprint)
	return born, lines, req, nil
}

// cloudBackSignature has the new key say that it belongs to the main key, which is the one signature that the admin role makes with it.
func (r *run) cloudBackSignature(prep *changePrep, m *changeMaker, w *cloudKeyProgress, key crypto.Signer, public *ecdsa.PublicKey) (*handoff.Request, string, error) {
	sub := r.plan.Bindings.Subkeys[0]
	subkey, err := openpgp.NewSubkey(public, r.plan.Time)
	if err != nil {
		return nil, "", ownErr(err, "the new key is not a subkey of the profile")
	}
	primary, err := openpgp.AdoptedPrimaryKey(prep.op.key)
	if err != nil {
		return nil, "", ownErr(err, "the main key cannot be read as a primary")
	}
	planned, err := m.next(r.ctx, files.KindSubkeyBackSignature, sub.Request)
	if err != nil {
		return nil, "", err
	}
	w.signs = true
	req, err := handoff.MakeSubkeyRequest(derSigner{key}, handoff.SubkeyRequest{
		Stem: sub.Request, Subkey: subkey, Capability: sub.Capability, Primaries: []*openpgp.PrimaryKey{primary},
		SignedAt: r.plan.Time, Store: handoff.StoreKMS, KeyARN: w.arn,
	})
	if err != nil {
		return nil, "", ownErr(err, "the back signature was not made: %s", causeText(err))
	}
	_, backs, err := openpgp.SplitSubkeyFile(req.Files[handoff.FileSubkey], 1)
	if err != nil || len(backs) != 1 {
		return nil, "", ownErr(err, "the back signature cannot be read again")
	}
	if err := m.countBy(planned, subkey.Fingerprint(), backs[0]); err != nil {
		return nil, "", err
	}
	w.signs = false
	return req, subkey.Fingerprint(), nil
}

// derSigner gives a signature of the cloud key service, which is DER, as a card gives it: r and s, 48 bytes each.
type derSigner struct{ key crypto.Signer }

// Sign implements [openpgp.DigestSigner].
func (s derSigner) Sign(digest []byte) ([]byte, error) {
	der, err := s.key.Sign(nil, digest, crypto.SHA384)
	if err != nil {
		return nil, err
	}
	var rs struct{ R, S *big.Int }
	const size = 48
	if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 || rs.R.BitLen() > size*8 || rs.S.BitLen() > size*8 {
		return nil, errors.New("the signature is not an ECDSA signature of P-384")
	}
	out := make([]byte, 2*size)
	rs.R.FillBytes(out[:size])
	rs.S.FillBytes(out[size:])
	return out, nil
}

// left takes what the service may hold after the birth failed: the name of the key, and whether one may stand with no name.
func (w *cloudKeyProgress) left(err error) {
	var stop *cloudkms.BirthError
	if !errors.As(err, &stop) {
		return
	}
	if w.unknown = stop.Unknown; w.arn == "" && len(stop.Left) > 0 {
		w.arn = stop.Left[0]
	}
}

// cloudKeyStop says why the birth stopped. What it left is said by [run.cloudKeyWords], so it is said once.
func cloudKeyStop(err, own error) error {
	step := ""
	var stop *cloudkms.BirthError
	if errors.As(err, &stop) {
		step, err = " ("+stop.Step+")", stop.Cause
	}
	if own != nil {
		return ownErr(own, "the making of the signing key stopped%s", step)
	}
	return ownErr(err, "the making of the signing key stopped%s: %s", step, causeText(err))
}

// afterAttempt gives an error that a check before the attempt can have too the words of a stop: the attempt was written by then.
func afterAttempt(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	return ownf("%s", strings.ReplaceAll(causeText(err), "nothing was written", "the main key did not sign for it"))
}

// cloudKeyWords says what the service may hold after a stop, and whether the request of the key stands.
func (r *run) cloudKeyWords(w *changeProgress) string {
	c := w.cloud
	if c == nil {
		return ""
	}
	place := r.plan.CloudKey().KeyPlace()
	switch {
	case c.arn != "":
		words := "; the signing key " + jsonset.EscapeExact(c.arn) + " was made"
		if c.signs {
			words += ", and it may have made a signature that no line of the journal lists"
		}
		return words + "; " + r.requestWords(w)
	case !c.asked:
		return "; the service was not asked for a key"
	case c.unknown:
		return "; the service was asked for the signing key and no name came back: a key may stand in the " + place
	}
	return "; the service made no key"
}

// cloudKeyGoOn says what the next apply does with the key of a stopped run.
func (r *run) cloudKeyGoOn(w *changeProgress) string {
	switch c := w.cloud; {
	case c == nil || c.arn == "" && !c.unknown:
		return ""
	case len(w.requests) > 0 && requestStands(r.in.Writer.FS, w.requests[0]):
		return "; the request stands, so the next apply binds this key and makes no new one"
	}
	return "; this key is never used, and the next apply makes a new one: ritueel deletes no key, and ritueel close names it and says how the holder ends it"
}

// sayCloudAudit says, once the root card signed for a signing key in the cloud key service and the record stands, what nothing in the bundle can show:
// whether someone else signed with the key before. Such a signature verifies for as long as the key is bound. It counts the signatures of everybody, since
// a key that was not made as the history says had another policy, under which anybody may have signed.
func (r *run) sayCloudAudit(p *changePrep) {
	if p.cloud == nil || p.cloud.read == nil {
		return
	}
	where := "this ceremony"
	if !r.plan.MakesCloudKey() {
		if where = "the ceremony that made the key"; r.plan.cloudMadeBy != "" {
			where = "the ceremony " + jsonset.EscapeExact(r.plan.cloudMadeBy)
		}
	}
	r.console.Err("before the first release, look in the audit trail of the account for every Sign with the key %s, by any role or user. The trail can be some minutes late. "+
		"Exactly one Sign is right: the one that the role %s made in %s. The trials beside it have DryRun and made no signature. "+
		"When there is another one, or none, do not use the key: revoke it with ritueel revoke --lost %s",
		jsonset.EscapeExact(p.cloud.read.KeyARN), jsonset.EscapeExact(r.plan.CloudKey().AdminRole), where, p.cloud.fingerprint)
}

// cloudSigningLines are the lines of close for the signing key that the stopped run asked the cloud key service for.
func (f *closeFacts) cloudSigningLines() []string {
	k := cloudKeyOf(f.plan, f.births)
	if k == nil || len(f.born) != 1 {
		return nil
	}
	esc, b := jsonset.EscapeExact, f.born[0]
	request := "requests/" + esc(b.request) + "/"
	var lines []string
	switch {
	case !k.asked:
		lines = append(lines, "the journal does not say that the cloud key service was asked for the signing key, so this run made none")
	case k.arn == "" && f.noCloudKey:
		return append(lines, "the cloud key service made no signing key in this run: the run itself saw that before it stopped, so no key of it is left there")
	case k.arn == "":
		lines = append(lines,
			"the cloud key service was asked for the signing key and no name of a key is in the journal, so a key may exist that is named nowhere here",
			fmt.Sprintf("  look for it: in the %s, a key with the description \"a signing key of ritueel: %s\" and these tags: %s", esc(k.plan.KeyPlace()), esc(k.name), strings.Join(f.cloudSigningTags(k), ", ")))
		if words := notTheseKeys(f.boundKeys); words != "" {
			lines = append(lines, "  "+words)
		}
	default:
		lines = append(lines, "the signing key was made: "+esc(k.arn))
		if k.digest != "" {
			lines = append(lines, "  its public key was read back: SHA-256 "+k.digest)
		}
	}
	if f.birthsCut {
		lines = append(lines, "the last line of the journal of births was cut and is not counted: it may have held the name of a key")
	}
	if !k.asked {
		return lines
	}
	switch b.stands {
	case standsYes:
		return append(lines, request+" stands: the next apply binds its key and makes no new key")
	case standsUnknown:
		lines = append(lines, "whether "+request+" stands was not established: look before the next apply")
	default:
		lines = append(lines, "no "+request+" stands, so this key is never used: no main key signed for it, and the next apply makes a new one")
	}
	return append(lines, "a key costs money until it is deleted. ritueel deletes no key and did not ask the service what stands now")
}

// cloudSigningTags are the tags of the key, with which one without a known name is found.
func (f *closeFacts) cloudSigningTags(k *cloudKeyLeftover) []string {
	tags := []string{cloudkms.TagRoot + "=" + jsonset.EscapeExact(k.label), cloudkms.TagPurpose + "=" + cloudkms.PurposeSigning}
	if f.plan.CeremonyTime != "" {
		tags = append(tags, cloudkms.TagOpenPGPCreated+"="+f.plan.CeremonyTime)
	}
	if f.plan.Root != nil && f.plan.Root.Test {
		tags = append(tags, cloudkms.TagTest+"=true")
	}
	return tags
}

// cloudSigningWayOn says how the holder ends a key that no ceremony will use.
func (f *closeFacts) cloudSigningWayOn() []string {
	k := cloudKeyOf(f.plan, f.births)
	if k == nil || !k.asked || len(f.born) != 1 || f.born[0].stands == standsYes || k.arn == "" && f.noCloudKey {
		return nil
	}
	then := "then"
	if k.arn == "" { // which key it is stands in the lines before
		then = "then, only when a key with that description and all those tags stands,"
	}
	return []string{
		"look at the audit trail of the account first: this ceremony had the signing key sign at most once, by the role " + jsonset.EscapeExact(k.plan.AdminRole),
		fmt.Sprintf("%s schedule its deletion with the role %s and a waiting period of 30 days", then, jsonset.EscapeExact(k.plan.DeletionRole)),
	}
}

// checkCloudJournal holds the journal of births to the key that the run made, and returns the key that signed, by the name of its request.
func checkCloudJournal(p *PlanOut, made *ChangeMade, births JournalRead, held map[string]string) (map[string]string, error) {
	bad := func(format string, args ...any) error {
		return artifactErr("journals", "births.jsonl", format, args...)
	}
	born, err := files.ReadCloudSigningBirth(p.CloudKey(), p.Bindings.Label, births.Lines)
	switch {
	case err != nil:
		return nil, bad("%s", causeText(err))
	case len(made.Births) != 1 || born.KeyARN != made.Births[0].Place || born.PublicKeySHA256 != made.Births[0].PublicKeySHA256 || held[born.PublicKeySHA256] == "":
		return nil, bad("does not name the signing key that was bound")
	case !slices.EqualFunc(births.Lines, made.BirthJournal.Lines, func(a, b []byte) bool { return string(a) == string(b) }):
		return nil, bad("does not hold the lines that were written")
	}
	return map[string]string{made.Births[0].Request: made.Births[0].Fingerprint}, nil
}

// requestStands reports whether the folder of the request stands; one that cannot be looked at may.
func requestStands(fsys fsx.FS, name string) bool {
	_, err := fsx.ReadDir(fsys, "requests/"+name)
	return !errors.Is(err, fs.ErrNotExist)
}
