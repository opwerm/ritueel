package ceremony

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	evidencekms "ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the part of a binding that is of a signing key in the cloud key service (record 0032, rules 3 and 4): an entry of signing_keys in
// ritueel.yaml. Find takes one such key for a ceremony of its own. The plan says where the key is and who may do what with it. cloud_signing_run.go
// makes the key and has it sign its back signature, and the root card then binds it as it binds any other subkey.

// The reasons that a plan gives in leaves_out for an entry of signing_keys.
const (
	bindLeftCloudAlone = "a signing key in the cloud key service has a ceremony of its own: run apply again after this one"
	bindLeftCloudBound = "an earlier ceremony bound the signing key of this entry; ritueel apply renews its binding when that is due, unless the key was revoked, and it changes no key policy: for another key, account, Region or role write an entry with a new name"
)

// CloudKey reports whether the plan binds a signing key in the cloud key service, and returns where that key is; nil for every other plan.
func (p *PlanOut) CloudKey() *files.CloudSigningPlan {
	if p == nil || p.Plan == nil {
		return nil
	}
	return p.Plan.CloudSigningKey
}

// MakesCloudKey reports whether the ceremony of the plan makes the signing key in the cloud key service that it binds.
func (p *PlanOut) MakesCloudKey() bool { return p.CloudKey() != nil && len(p.CardBirths) > 0 }

// BindsCloudKey reports whether the plan that this Found makes binds a signing key in the cloud key service.
func (f *Found) BindsCloudKey() bool {
	return f != nil && slices.ContainsFunc(f.binds, func(b bindWanted) bool { return b.delegation.Cloud != nil })
}

// MakesCloudKey reports whether the ceremony of this Found makes that key. When it does not, a finished request stands, and its plan reads the key.
func (f *Found) MakesCloudKey() bool {
	return f != nil && slices.ContainsFunc(f.binds, bindWanted.makesCloudKey)
}

// makesCloudKey reports whether the key is made in the cloud key service in this ceremony.
func (b bindWanted) makesCloudKey() bool { return b.delegation.Cloud != nil && b.request == nil }

// findCloudKeys adds to found the entries of signing_keys. One of them is bound when nothing else is: the first with a finished request, which a stopped
// ceremony left, and else the first by name. The others are left out. The entries of the plan stay in the order of the names.
func findCloudKeys(fsys fsx.FS, found *Found, cloud []*wanted.Delegation, isBound func(string) bool, requests []string) error {
	at, due := -1, len(found.Applies) == 0
	for i, d := range cloud {
		if due && !isBound(d.Name) && (at < 0 || slices.Contains(requests, d.Name) && !slices.Contains(requests, cloud[at].Name)) {
			at = i
		}
	}
	for i, d := range cloud {
		object := leftOutDelegationPrefix + d.Name
		switch {
		case isBound(d.Name):
			found.LeavesOut = append(found.LeavesOut, LeftOut{Object: object, Reason: bindLeftCloudBound})
			continue
		case i != at:
			found.LeavesOut = append(found.LeavesOut, LeftOut{Object: object, Reason: bindLeftCloudAlone})
			continue
		}
		b := bindWanted{delegation: d}
		if slices.Contains(requests, d.Name) {
			req, err := loadBindRequest(fsys, d.Name)
			if err != nil {
				return err
			}
			b.request = req
		}
		left, err := closedCloudKeys(fsys, found.Facts)
		if err != nil {
			return err
		}
		if b.request != nil {
			b.madeBy, b.notOurs = judgeOrigin(d, b.request, left)
		}
		if err := noteLeftCloudKeys(fsys, found, left, b.request); err != nil {
			return err
		}
		found.Applies = append(found.Applies, Change{Change: changeBind, Object: object})
		found.binds = append(found.binds, b)
	}
	slices.SortFunc(found.LeavesOut, func(a, b LeftOut) int {
		if a.Object < b.Object {
			return -1
		}
		return 1
	})
	return nil
}

// closedCloudKeys are the signing keys that the closed attempts of the history asked the cloud key service for, in the order of the history.
func closedCloudKeys(fsys fsx.FS, facts *personalstate.Facts) ([]*cloudKeyLeftover, error) {
	var out []*cloudKeyLeftover
	for _, closed := range facts.Closed {
		k, err := closedCloudKey(fsys, closed.Ceremony)
		if err != nil {
			return nil, fmt.Errorf("the closed ceremony %s cannot be read, so which keys it left in the cloud key service is not known; nothing was written: %w", jsonset.EscapeExact(closed.Ceremony), err)
		}
		if k != nil && k.asked {
			k.ceremony = closed.Ceremony
			out = append(out, k)
		}
	}
	return out, nil
}

// noteLeftCloudKeys says of the closed attempts that a key of them may still stand: no main key signed for it, and it is not the key that is bound now.
// The name of its entry has no part in this: the entry may have a new name by now.
func noteLeftCloudKeys(fsys fsx.FS, found *Found, left []*cloudKeyLeftover, now *handoff.Request) error {
	if len(left) == 0 {
		return nil
	}
	bound, err := boundOf(fsys, found.Key)
	if err != nil {
		return err
	}
	good, err := BoundCloudKeys(fsys)
	if err != nil {
		return err
	}
	arn := ""
	if now != nil {
		if k, err := readStandingKey(now); err == nil {
			arn = k.arn
		}
	}
	for _, k := range left {
		if k.digest != "" && bound[k.digest] || k.arn != "" && (k.arn == arn || slices.Contains(good, k.arn)) {
			continue
		}
		which, find := "a key that has no name in the bundle", ""
		if k.arn != "" {
			which = "the key " + jsonset.EscapeExact(k.arn)
		} else {
			// the key that is bound can have the same description, when its entry kept its name
			find = fmt.Sprintf("it is the one with the description \"a signing key of ritueel: %s\" and the tag %s=%s; ", jsonset.EscapeExact(k.name), cloudkms.TagOpenPGPCreated, k.created)
			if words := notTheseKeys(good); words != "" {
				find += words + "; "
			}
			if arn != "" && !slices.Contains(good, arn) {
				find += "it is not " + jsonset.EscapeExact(arn) + ", which this ceremony binds; "
			}
		}
		found.Notes = append(found.Notes, fmt.Sprintf("the closed attempt %s for the signing key %s may have left %s in the %s: %sthis ceremony does not use it; "+
			"when it still stands and nothing else needs it, let the role %s schedule its deletion", jsonset.EscapeExact(k.ceremony), jsonset.EscapeExact(k.name), which, k.plan.KeyPlace(), find, jsonset.EscapeExact(k.plan.DeletionRole)))
	}
	return nil
}

// notTheseKeys says of a key whose name did not come back that it is none of these, which the main key signed for; "" for none.
func notTheseKeys(good []string) string {
	if len(good) == 0 {
		return ""
	}
	var names []string
	for _, arn := range good {
		names = append(names, jsonset.EscapeExact(arn))
	}
	return "it is not " + strings.Join(names, " or ") + ", which the main key signed for"
}

// BoundCloudKeys are the names of the keys in the cloud key service that the records of the history say the main key signed for, in the order of the
// history. No text may tell a person to delete one of them as a key that a stopped run left.
func BoundCloudKeys(fsys fsx.FS) ([]string, error) {
	folders, err := fsx.ReadDir(fsys, historyDir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range folders {
		if fsx.HasTempPrefix(d.Name()) {
			continue
		}
		raw, err := fsx.ReadFile(fsys, historyDir+"/"+d.Name()+"/"+files.RecordFile)
		if errors.Is(err, fs.ErrNotExist) {
			continue // a stopped ceremony signed for nothing
		}
		if err != nil {
			return nil, err
		}
		rec, err := files.ReadRecord(raw)
		if err != nil {
			return nil, err
		}
		var names []string
		if rec.CloudSigningKey != nil {
			names = append(names, rec.CloudSigningKey.KeyARN)
		}
		for _, r := range rec.Requests { // a request that a person brought names its key here
			if arn, ok := r.Evidence["key_arn"].(string); ok {
				names = append(names, arn)
			}
		}
		for _, arn := range names {
			if arn != "" && !slices.Contains(out, arn) {
				out = append(out, arn)
			}
		}
	}
	return out, nil
}

// standingKey is what the two files of a finished request say of its key. The checks of the contract hold them to the service.
type standingKey struct{ arn, digest, created string }

func readStandingKey(req *handoff.Request) (standingKey, error) {
	proof, err := handoff.ReadProof(req.Files[handoff.FileProof])
	if err != nil {
		return standingKey{}, err
	}
	var evidence struct {
		KeyARN string `json:"key_arn"`
	}
	if proof.Store != handoff.StoreKMS || json.Unmarshal(proof.Evidence, &evidence) != nil {
		return standingKey{}, errors.New("it is not for a key in the cloud key service")
	}
	pkt, _, err := openpgp.SplitSubkeyFile(req.Files[handoff.FileSubkey], 1)
	if err != nil {
		return standingKey{}, err
	}
	sub, err := openpgp.ReadSubkey(pkt)
	if err != nil {
		return standingKey{}, err
	}
	digest, err := spkiDigest(sub.PublicKey())
	if err != nil {
		return standingKey{}, err
	}
	return standingKey{arn: evidence.KeyARN, digest: digest, created: timeText(sub.Created())}, nil
}

// judgeOrigin holds a finished request to the ceremony that made its key: a closed one of this history, for the same entry and with the account, the
// Region and the roles that the entry has now. Whoever can write a request can name any key, and one that nobody here made may have signed before. The
// service is not asked for this, so the refusal stands also when the entry names another account.
//
// It returns the name of that ceremony, for the person: the records of the history hold each other and no signature holds them, so whoever can write in the
// bundle can write such a ceremony too, and only the person knows which ones took place.
func judgeOrigin(d *wanted.Delegation, req *handoff.Request, left []*cloudKeyLeftover) (madeBy string, err error) {
	name := jsonset.EscapeExact(d.Name)
	key, err := readStandingKey(req)
	if err != nil {
		return "", refused(ReasonRequestRefused, "the request requests/%s cannot be read: %s. To go on, %s", name, errText(err), takeRequestAway(d.Name))
	}
	i := slices.IndexFunc(left, func(k *cloudKeyLeftover) bool {
		return k.origin != nil && k.origin.Made(d.Name, key.created, key.arn, key.digest)
	})
	if i < 0 {
		return "", refused(ReasonRequestRefused, "no ceremony of this bundle made the key of the request requests/%s: no closed attempt for this entry names the key %s in its journal of births, so it is not bound. "+
			"Find out who put the request there. To go on, %s", name, jsonset.EscapeExact(key.arn), takeRequestAway(d.Name))
	}
	origin := left[i].origin
	if what, was := origin.Differs(&files.CloudSigningPlan{Account: d.Cloud.Account, Region: d.Cloud.Region, AdminRole: d.Cloud.AdminRole, SigningRole: d.Cloud.SigningRole,
		DeletionRole: d.Cloud.DeletionRole}); what != "" {
		return "", refused(ReasonRequestRefused, "the key of the request requests/%s was made for another %s than the entry names now: it was %s. %s", name, what, jsonset.EscapeExact(was),
			cloudWaysOut(d.Name, &origin.Place, key.arn))
	}
	return left[i].ceremony, nil
}

// takeRequestAway is the way out when the key of a finished request is not to be bound, or cannot be.
func takeRequestAway(entry string) string {
	return "take the folder requests/" + jsonset.EscapeExact(entry) + "/ away: the next apply makes a key of its own"
}

// cloudWaysOut says what a person does when the key of a finished request no longer fits its entry.
func cloudWaysOut(entry string, k *files.CloudSigningPlan, arn string) string {
	name := jsonset.EscapeExact(entry)
	return fmt.Sprintf("Put the entry %s back as it was, and the key too when it was changed. Or give the entry a new name in signing_keys: the next apply then makes another key; "+
		"and let the role %s schedule the deletion of the key %s, when it still stands", name, jsonset.EscapeExact(k.DeletionRole), jsonset.EscapeExact(arn))
}

// withWaysOut adds them to a refusal by a check of the key of a finished request. Every other error stays as it is, and so does a refusal of the request
// alone, which has a way out of its own.
func (b bindWanted) withWaysOut(err error, k *files.CloudSigningPlan) error {
	var r *RefusedError
	if b.request == nil || k == nil || !errors.As(err, &r) || slices.Equal(r.Reasons, []string{ReasonRequestRefused}) {
		return err
	}
	key, kerr := readStandingKey(b.request)
	if kerr != nil {
		return err
	}
	const end = "; nothing was written"
	return &RefusedError{Reasons: r.Reasons, Msg: strings.TrimSuffix(r.Error(), end) + ". " + cloudWaysOut(b.delegation.Name, k, key.arn) + end}
}

// cloudKeyLeftover is what an attempt says of the signing key that its plan makes in the cloud key service.
type cloudKeyLeftover struct {
	// ceremony is the name of the attempt, "" when the caller knows it.
	ceremony string
	plan     *files.CloudSigningPlan
	// name is the name of the entry, and label that of the main key.
	name, label string
	// created is the time of the ceremony, which the key has in a tag.
	created string
	// asked is true when the service was, or was about to be, asked for the key; arn is its name, "" for none; digest is that of its public key.
	asked       bool
	arn, digest string
	// origin is the finished key, nil when the journal of births names none.
	origin *files.CloudSigningOrigin
}

// cloudKeyOf reads the plan and the journal of births of an attempt. It is nil when the plan makes no signing key in the cloud key service.
func cloudKeyOf(plan *files.Plan, births [][]byte) *cloudKeyLeftover {
	if plan.CloudSigningKey == nil || plan.CloudSigningKey.KeyARN != "" {
		return nil
	}
	sub, ok := plan.CloudSigningSubkey()
	if !ok {
		return nil
	}
	k := &cloudKeyLeftover{plan: plan.CloudSigningKey, name: sub.Entry, label: sub.Label, created: plan.CeremonyTime}
	if origin, ok := files.CloudSigningOriginOf(plan, births); ok {
		k.origin = &origin
	}
	for _, raw := range births {
		l, err := files.ReadBirthLine(raw)
		if err != nil {
			continue // every line was read before
		}
		k.asked = true
		switch l.Step {
		case files.StepMade:
			k.arn = l.Place
		case "":
			k.arn, k.digest = l.Place, l.PublicKeySHA256
		}
	}
	return k
}

// closedCloudKey is [cloudKeyOf] for a closed ceremony of the history.
func closedCloudKey(fsys fsx.FS, ceremony string) (*cloudKeyLeftover, error) {
	dir := historyDir + "/" + ceremony + "/"
	raw, err := fsx.ReadFile(fsys, dir+files.PlanFile)
	if err != nil {
		return nil, err
	}
	plan, err := files.ReadPlan(raw)
	if err != nil || plan.CloudSigningKey == nil {
		return nil, err
	}
	lines, _, err := fsx.ReadJournal(fsys, dir+files.BirthsFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return cloudKeyOf(plan, lines), nil
}

// signingSettings are the settings of the cloud key service for the key of a plan.
func signingSettings(k *files.CloudSigningPlan) cloudkms.SigningSettings {
	return cloudkms.SigningSettings{Account: k.Account, Region: k.Region, AdminRole: k.AdminRole, SigningRole: k.SigningRole, DeletionRole: k.DeletionRole}
}

// planCloudKey is the member cloud_signing_key of the plan for an entry of signing_keys. It asks the service nothing.
func planCloudKey(d *wanted.Delegation) (*files.CloudSigningPlan, error) {
	k := &files.CloudSigningPlan{Account: d.Cloud.Account, Region: d.Cloud.Region, AdminRole: d.Cloud.AdminRole, SigningRole: d.Cloud.SigningRole, DeletionRole: d.Cloud.DeletionRole}
	policy, err := signingSettings(k).Policy()
	if err != nil {
		return nil, fmt.Errorf("a wanted file is refused, and nothing was written: %w", &wanted.Error{Path: d.File.Path,
			Msg: "signing_keys, the entry " + d.Name + ": " + jsonset.EscapeExact(causeText(err))})
	}
	k.PolicySHA256 = files.Digest([]byte(policy))
	return k, nil
}

// planCloudBirth plans the subkey whose key the cloud key service makes, its birth, the back signature that the new key makes and the binding.
func planCloudBirth(d *wanted.Delegation, st *personalstate.State, place string, t time.Time) (sub PlanSubkey, born CardBirth, back, binding BindSignature, err error) {
	ends, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return sub, born, back, binding, fmt.Errorf("the end of a subkey cannot be computed: %w", err)
	}
	sub = PlanSubkey{Delegation: d.Name, Request: d.Name, Store: files.StoreAWSKMS, Capability: d.Capability, Created: timeText(t), Ends: timeText(ends)}
	born = CardBirth{Label: st.Label, Purpose: files.PurposeCloudSigning, Store: files.StoreAWSKMS, Place: place, Algorithm: birthAlgorithm, CreationTime: timeText(t)}
	return sub, born, backSignature(sub.Request, t), derivedBinding(sub, st.Fingerprint, t), nil
}

// signingAdmin takes the session of the admin role for the key of a plan, and looks whose it is.
func (e Env) signingAdmin(ctx context.Context, k *files.CloudSigningPlan) (*cloudkms.SigningAdmin, string, error) {
	if e.Cloud.SigningAdmin == nil {
		return nil, "", ownf("there is no way to a session of the admin role of the signing key; nothing was written")
	}
	admin, err := e.Cloud.SigningAdmin(ctx, signingSettings(k))
	if err != nil {
		return nil, "", cloudRefusal(err)
	}
	session, err := admin.Session(ctx)
	if err != nil {
		return nil, "", cloudRefusal(err)
	}
	return &admin, session, nil
}

// through has the checks of a request read its key through the session of the admin role, and through no other.
func (in ChangeInputs) through(admin *cloudkms.SigningAdmin) (ChangeInputs, error) {
	verifier, err := evidencekms.New(evidencekms.Config{Connector: admin.Evidence()})
	if err != nil {
		return in, ownErr(err, "the checks of the signing key could not be made; nothing was written")
	}
	out := ChangeInputs{Evidence: maps.Clone(in.Evidence), signing: admin}
	if out.Evidence == nil {
		out.Evidence = map[handoff.Store]handoff.EvidenceVerifier{}
	}
	out.Evidence[handoff.StoreKMS] = verifier
	return out, nil
}

// judgeCloudKey holds a signing key whose request passed the checks of the contract to more than those: it is the key that ritueel makes for this entry,
// with the policy and the tags of its birth. The contract lets every principal sign that the key policy lets sign; here that is the signing role alone.
func (in ChangeInputs) judgeCloudKey(ctx context.Context, f *Found, e *handoff.Evidence, subkeyFile []byte) error {
	if in.signing == nil {
		return ownf("there is no session to read the signing key with; nothing was written")
	}
	pkt, _, err := openpgp.SplitSubkeyFile(subkeyFile, 1)
	if err != nil {
		return ownErr(err, "the subkey of a request that was accepted cannot be read again; nothing was written")
	}
	sub, err := openpgp.ReadSubkey(pkt)
	if err != nil {
		return ownErr(err, "the subkey of a request that was accepted cannot be read again; nothing was written")
	}
	policy, err := in.signing.Check(ctx, e.Details[evidencekms.DetailKeyARN], sub.PublicKey(), signingTags(f.Key, sub.Created()))
	if err != nil {
		return cloudRefusal(err)
	}
	if policy != e.Details[evidencekms.DetailPolicySHA256] {
		return refused(string(cloudkms.CodePolicySign), "the key policy of the signing key changed between two reads")
	}
	return nil
}

// signingTags are the tags of a signing key below the main key: they are given in the call that makes it, so a key without a known name is found by them.
func signingTags(st *personalstate.State, created time.Time) cloudkms.Tags {
	return cloudkms.Tags{Root: st.Label, Purpose: cloudkms.PurposeSigning, OpenPGPCreated: created, Test: st.Test}
}

// checkCloudKey holds the member cloud_signing_key to the one subkey of the plan and to its birth.
func (d *bindPlanDoc) checkCloudKey() error {
	k, b := d.CloudSigningKey, d.Bindings
	cloud := slices.ContainsFunc(b.Subkeys, func(s PlanSubkey) bool { return s.Store == files.StoreAWSKMS })
	switch {
	case (k != nil) != cloud:
		return errors.New("cloud_signing_key is there exactly for a subkey of the store aws-kms")
	case k == nil:
		return nil
	case len(b.Subkeys) != 1 || b.RootCard == nil:
		return errors.New("a signing key in the cloud key service is bound alone, by a key on a root card")
	case (k.KeyARN == "") != (b.Subkeys[0].Fingerprint == ""):
		return errors.New("cloud_signing_key names the key exactly when it was made before")
	case len(d.Births) == 0:
		return nil
	}
	if x, want := d.Births[0], (CardBirth{Label: b.Label, Purpose: files.PurposeCloudSigning, Store: files.StoreAWSKMS, Place: k.KeyPlace(), Algorithm: birthAlgorithm,
		CreationTime: d.CeremonyTime}); !x.same(want) {
		return errors.New("births[1] is not the birth of the signing key in the cloud key service")
	}
	return nil
}

// same reports whether two births are one, with nothing that a closed attempt left.
func (b CardBirth) same(o CardBirth) bool {
	return b.Label == o.Label && b.Purpose == o.Purpose && b.Store == o.Store && b.Place == o.Place && b.Algorithm == o.Algorithm &&
		b.CreationTime == o.CreationTime && b.Touch == o.Touch && len(b.Destroys)+len(b.Unjournaled)+len(o.Destroys)+len(o.Unjournaled) == 0
}

// cloudKeyWords are the lines of a signing key in the cloud key service: where the key is, what it is and who may do what with it. The person confirms them.
func (p *PlanOut) cloudKeyWords(s PlanSubkey) []string {
	k, esc := p.CloudKey(), jsonset.EscapeExact
	if k == nil {
		return nil
	}
	name, place := esc(s.Delegation), fmt.Sprintf("the account %s, Region %s", esc(k.Account), esc(k.Region))
	var lines []string
	if k.KeyARN == "" {
		lines = append(lines,
			fmt.Sprintf("subkey 1: a new signing key %s, which AWS KMS makes in %s, made %s, ends %s", name, place, esc(s.Created), esc(s.Ends)),
			fmt.Sprintf("subkey 1: %s, for signatures only, in one Region and with no copy; it never leaves the service", birthAlgorithm),
			fmt.Sprintf("subkey 1: the role %s makes the key and signs with it once, in this ceremony, for the back signature", esc(k.AdminRole)),
			fmt.Sprintf("subkey 1: then the key policy is replaced, and ritueel tries until AWS KMS has refused that role %d times in a row. Only then the root card signs for the key", cloudkms.TrialsRefused),
			"subkey 1: this is no proof: a new key policy reaches the servers of AWS one after the other, and that can take some minutes",
			fmt.Sprintf("subkey 1: until then, whoever has a session of the role %s can sign with the key too. ritueel says after the root card signed what to look for in the audit trail", esc(k.AdminRole)))
	} else {
		stopped := "a stopped ceremony"
		if p.cloudMadeBy != "" {
			stopped = "the stopped ceremony " + esc(p.cloudMadeBy)
		}
		lines = append(lines,
			fmt.Sprintf("subkey 1: the signing key %s, fingerprint %s, in %s, made %s, ends %s", name, groupedFingerprint(s.Fingerprint), place, esc(s.Created), esc(s.Ends)),
			"subkey 1: its key is "+esc(k.KeyARN),
			"subkey 1: ritueel read the key, its policy and its tags for this plan, and no new key is made",
			"subkey 1: the history of this bundle says that "+stopped+" made the key. If you did not stop this ceremony, do not confirm",
			"subkey 1: whoever can write in the bundle can write such a history, and ritueel cannot see that. So look in the audit trail of the account before you confirm. The trail can be some minutes late",
			fmt.Sprintf("subkey 1: it must show one CreateKey for %s, by the role %s, at the time of that ceremony", esc(k.KeyARN), esc(k.AdminRole)),
			"subkey 1: it must show exactly one Sign with the key, by that role in that ceremony, and none by anybody else. The trials beside it have DryRun and made no signature",
			"subkey 1: when it shows anything else, do not confirm. "+capital(takeRequestAway(s.Delegation)))
	}
	return append(lines,
		fmt.Sprintf("subkey 1: under the final key policy only the role %s signs with the key, and a workflow takes that role: whoever can run it can sign as the software", esc(k.SigningRole)),
		fmt.Sprintf("subkey 1: the role %s manages the key and signs nothing more, but it can write another key policy: look at the audit trail of the account for one", esc(k.AdminRole)),
		fmt.Sprintf("subkey 1: the role %s can schedule the deletion of the key; ritueel deletes no key", esc(k.DeletionRole)),
		"subkey 1: the key policy that ritueel writes has the digest "+esc(k.PolicySHA256))
}

// FoundCloudKeyWords are the lines that the person confirms when the plan binds a signing key that a stopped ceremony left,
// without the number of the subkey. Nothing for any other plan.
func (p *PlanOut) FoundCloudKeyWords() []string {
	if k := p.CloudKey(); k == nil || k.KeyARN == "" || p.Bindings == nil {
		return nil
	}
	var lines []string
	for _, s := range p.Bindings.Subkeys {
		if s.Store != files.StoreAWSKMS {
			continue
		}
		for _, line := range p.cloudKeyWords(s) {
			lines = append(lines, strings.TrimPrefix(line, "subkey 1: "))
		}
	}
	return lines
}

// AcceptedCloudKeyLimit is the limit of a signing key in the cloud key service, beside that of the root card.
const AcceptedCloudKeyLimit = "The signing key is in an AWS account. Whoever controls that account can let another role sign with it."
