package ceremony_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cli"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/sheet"
	"ritueel.id/ritueel/internal/verifier"
)

// The signing key of a software key in the cloud key service: born in the made-up service of package kmstest, bound by a simulated root card. Nothing
// here asks the real service. The names start with cs.

const csName = "release-2027-01"

// csEntry is one entry of signing_keys whose signing role is its own.
func csEntry(name, signer string) string {
	return "  - name: " + name + "\n    store: aws-kms\n    account: \"" + klAccount + "\"\n    region: " + klRegion + "\n    admin_role: " + klRole("key-admin") +
		"\n    signing_role: " + klRole(signer) + "\n    deletion_role: " + klRole("key-deletion") + "\n"
}

// csW is a born software key and an account of the made-up service with the three roles.
type csW struct {
	*rkW
	world *kmstest.World
	// as is the role of the session that a run gets, and wrap changes its client.
	as   string
	wrap func(*kmstest.Client) cloudkms.SigningAdminAPI
	// sessions counts the sessions that were taken, and hook runs before each.
	sessions int
	hook     func(n int)
}

func csNew(t *testing.T, entries ...string) *csW {
	t.Helper()
	m, _, _ := sbBorn(t)
	return csOf(m, entries...)
}

// csOf adds the entries and an account with no key to a born software key.
func csOf(m *mrW, entries ...string) *csW {
	if len(entries) == 0 {
		entries = []string{csEntry(csName, "release")}
	}
	m.write("ritueel.yaml", strings.Replace(sbSettings, "stores: [piv]", "stores: [piv, aws-kms]", 1)+"signing_keys:\n"+strings.Join(entries, ""))
	m.console.Reset()
	w := &csW{rkW: &rkW{mrW: m, rootPIN: bytes.Clone(mmkPINs[0])}, world: kmstest.New(klAccount), as: "key-admin"}
	w.world.Principal(klRole("key-admin"), "kms:CreateKey", "kms:TagResource")
	for _, r := range []string{"release", "night", "key-deletion", "someone"} {
		w.world.Principal(klRole(r))
	}
	w.now = w.now.Add(time.Hour)
	w.ride = w.inputs
	w.cloud = ceremony.CloudSessions{SigningAdmin: func(_ context.Context, s cloudkms.SigningSettings) (cloudkms.SigningAdmin, error) {
		w.sessions++
		if w.hook != nil {
			w.hook(w.sessions)
		}
		c := w.world.Client(klRegion, klRole(w.as))
		a := cloudkms.SigningAdmin{Settings: s, Key: c, Identity: c, Pause: func(ctx context.Context, _ time.Duration) error { return ctx.Err() }}
		if w.wrap != nil {
			a.Key = w.wrap(c)
		}
		return a, nil
	}}
	return w
}

func (w *csW) inputs(in *ceremony.RunIn) {
	in.KeyDir, in.BundleDir, in.Passphrases = "", "", nil
	in.RootSign = ceremony.RootSignIn{Prompts: w, Open: w.openRoot}
}

// PIN is the person at the PIN of the root card, which comes after the confirmation.
func (w *csW) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	if w.onPIN != nil {
		w.onPIN()
	}
	return w.rkW.PIN(ctx, card, serial)
}

// calm takes every fault away.
func (w *csW) calm() {
	w.onSign, w.rootOpenErr, w.fsst.onOp, w.fsst.at, w.clockHook, w.lineHook, w.wrap, w.hook, w.as = nil, nil, nil, 0, nil, nil, nil, nil, "key-admin"
	w.cards[0].Touch()
	w.console.Reset()
}

// may reports whether the role signs a digest with the key, by its key policy.
func (w *csW) may(arn, role string) bool {
	return w.world.Can(arn, klRole(role), "kms:Sign", map[string]string{"kms:SigningAlgorithm": "ECDSA_SHA_384", "kms:MessageType": "DIGEST"})
}

// releases signs a file with the command, as a workflow does, and holds the signature to GnuPG and to sqv.
func (w *csW) releases(arn, fingerprint string) {
	t := w.t
	t.Helper()
	dir, content := t.TempDir(), "the release\n"
	st := w.state()
	ring := w.read(st.SetDir + "/keyring.gpg")
	for name, data := range map[string][]byte{"sums": []byte(content), "keyring.gpg": st.Published().OwnCertificate} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	now := w.now.Add(time.Hour)
	code := cli.Run(t.Context(), []string{"sign", "release", filepath.Join(dir, "sums"), "--public", filepath.Join(dir, "keyring.gpg"),
		"--signing-key", fingerprint, "--kms-key", arn}, cli.Env{
		Harden: func(func(error)) error { return nil }, Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr,
		Build: buildinfo.Info{Version: "v1.2.3", Commit: "abc"}, Now: func() time.Time { return now },
		SigningService: func(_ context.Context, region string) (cloudkms.SigningAPI, error) {
			return w.world.Client(region, klRole("release")), nil
		},
	})
	if code != cli.ExitOK {
		t.Fatalf("sign release: %d %s%s", code, stdout.String(), stderr.String())
	}
	sig, err := os.ReadFile(filepath.Join(dir, "sums.asc"))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.GPGVVerify(t, ring, sig, []byte(content), st.Published().Fingerprint); err != nil {
		t.Errorf("gpgv refuses the signature of the release: %v", err)
	}
	if err := verifier.SQVVerify(t, ring, sig, []byte(content), st.Published().Fingerprint, now.Add(time.Second)); err != nil {
		t.Errorf("sqv refuses the signature of the release: %v", err)
	}
}

// csAudit is what a ceremony says at its end about the audit trail. The rule is on the number of signatures by anybody: the admin role is only one of those
// who could have signed.
func csAudit(arn string) string {
	return "look in the audit trail of the account for every Sign with the key " + arn + ", by any role or user. The trail can be some minutes late. " +
		"Exactly one Sign is right: the one that the role " + klRole("key-admin") + " made"
}

// The words about the audit trail do not wait for the last check of the run: when that check fails, the root card has signed for the key.
func TestTheAuditTrailIsNamedAlsoWhenTheLastCheckFails(t *testing.T) {
	w := csNew(t)
	w.now = w.now.Add(time.Second)
	p, found := w.mustPlan()
	w.fsst.flip, w.fsst.flipAt = p.Name+"/record.json", 2 // the first read is that of the write
	_, err := w.run(p, found)
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) || stop.Step != ceremony.StepCheck || w.rootSigns != 1 {
		t.Fatalf("%v, %d signatures of the root card", err, w.rootSigns)
	}
	w.says(w.console.String(), csAudit(w.world.ARNs()[0]), "do not use the key", "ritueel revoke --lost ")
}

func TestTheSigningKeyOfASoftwareKeyInTheCloud(t *testing.T) {
	w := csNew(t)
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("the ceremony:%v\n%s", err, w.console)
	}
	arns := w.world.ARNs()
	if len(arns) != 1 || w.world.Count("CreateKey") != 1 || w.world.Count("Sign") != 1 || w.world.Count("PutKeyPolicy") != 1 {
		t.Fatalf("the keys %v after %v", arns, w.world.Calls())
	}
	arn := arns[0]
	if !w.may(arn, "release") || w.may(arn, "key-admin") || w.may(arn, "key-deletion") || w.may(arn, "someone") {
		t.Error("another role than the signing role alone may sign")
	}
	key, _ := w.world.Get(arn)
	if key.Tags[cloudkms.TagRoot] != "B" || key.Tags[cloudkms.TagPurpose] != cloudkms.PurposeSigning {
		t.Errorf("the tags are %v", key.Tags)
	}
	if w.rootSigns != 1 || w.rootOpen {
		t.Errorf("%d signatures of the root card, open: %v", w.rootSigns, w.rootOpen)
	}
	said := w.console.String()
	sbWords(t, "the ceremony", said)
	w.says(said, "a new signing key "+csName+", which AWS KMS makes in the account "+klAccount+", Region "+klRegion, "ECDSA P-384", "the role "+klRole("key-admin")+" makes the key and signs with it once",
		"only the role "+klRole("release")+" signs with the key", "the role "+klRole("key-deletion")+" can schedule the deletion", ceremony.AcceptedCloudKeyLimit,
		"AWS KMS made the key "+arn, "was read back", "touch 1 of 1: touch the root card root-a",
		"until AWS KMS has refused that role 5 times in a row", "this is no proof", "until then, whoever has a session of the role "+klRole("key-admin")+" can sign with the key too",
		csAudit(arn), "in this ceremony")
	if at := strings.LastIndex(said, csAudit(arn)); at < strings.LastIndex(said, "touch 1 of 1") {
		t.Error("what to look for is not said after the root card signed")
	}
	if w.world.Count(kmstest.SignDryRun) != 6 {
		t.Errorf("%d trials of a signature", w.world.Count(kmstest.SignDryRun))
	}
	if strings.Contains(said, "day card") {
		t.Errorf("the words name a day card:\n%s", said)
	}
	if n := w.sbKeyring(); n != 1 {
		t.Errorf("the published key has %d subkeys", n)
	}
	w.clean("after the ceremony")

	// the plan, the journal and the record
	k := p.Plan.CloudSigningKey
	if p.Plan.Version != 2 || k == nil || k.KeyARN != "" || k.Account != klAccount || k.Region != klRegion || k.SigningRole != klRole("release") {
		t.Errorf("the plan has version %d and %+v", p.Plan.Version, k)
	}
	rec := w.record(p.Name)
	if c := rec.CloudSigningKey; rec.Version != 2 || c == nil || c.KeyARN != arn || c.PolicySHA256 != k.PolicySHA256 || !files.SessionOfRole(c.RoleSession, klRole("key-admin")) {
		t.Errorf("the record has version %d and %+v", rec.Version, rec.CloudSigningKey)
	}
	if lines := bytes.Count(w.read("history/"+p.Name+"/births.jsonl"), []byte("\n")); lines != 3 {
		t.Errorf("the journal of births has %d lines", lines)
	}
	if lines := bytes.Count(w.read("history/"+p.Name+"/signatures.jsonl"), []byte("\n")); lines != 2 {
		t.Errorf("the journal of signatures has %d lines", lines)
	}
	if !w.exists("requests/" + csName + "/" + csName + ".proof.json") {
		t.Error("the request does not stand")
	}
	for _, args := range [][]string{{"status"}, {"check", "history"}} {
		out := w.cli("", args...)
		if out.code != 0 {
			t.Errorf("%v: %d %s %s", args, out.code, out.stdout, out.stderr)
		}
		sbWords(t, strings.Join(args, " "), out.stdout+out.stderr)
		if args[0] == "status" {
			w.says(out.stdout+out.stderr, "its key is in AWS KMS: "+arn)
		}
	}
	w.releases(arn, rec.Requests[0].Key)
	facts, err := sheet.Read(w.ctx, w.fs(), w.now, sheet.Owner{ID: "acme", Name: "acme"})
	if err != nil || len(facts.NotKnown) != 1 || !strings.Contains(facts.NotKnown[0], "a signing key in AWS KMS") {
		t.Errorf("the sheet says %+v, %v", facts, err)
	}

	// a second run has nothing to do and asks the service nothing
	calls := len(w.world.Calls())
	if f := w.suFind(); len(f.Applies) != 0 || !f.Nothing() {
		t.Errorf("something is due: %v, %v", f.Applies, f.Notes)
	}
	if len(w.world.Calls()) != calls {
		t.Error("a look at the bundle asked the service")
	}

	// the yearly renewal signs the binding again, with no call to the service
	bound := w.now
	w.now = w.now.AddDate(0, 10, 0)
	rn := &rnW{rkW: w.rkW, bound: bound}
	rp, found := rn.plan()
	was := w.ride
	w.ride = func(in *ceremony.RunIn) { w.inputs(in); in.Wanted = found.RenewalWanted() }
	if _, err := w.run(rp, found); err != nil {
		t.Fatalf("the renewal: %v\n%s", err, w.console)
	}
	w.ride = was
	if len(w.world.Calls()) != calls {
		t.Error("the renewal asked the service")
	}
	w.clean("after the renewal")
	w.now = bound.AddDate(0, 14, 0) // after the first end
	w.releases(arn, rec.Requests[0].Key)

	// its end, by its fingerprint: the main key revokes it, and the words say what is left in the account
	w.console.Reset()
	w.ride = func(in *ceremony.RunIn) {
		w.inputs(in)
		in.Plan, in.Wanted, in.Keys = nil, nil, ceremony.NamedKeys{End: []ceremony.EndKey{{Fingerprint: rec.Requests[0].Key, Reason: openpgp.Compromised}}}
	}
	inner, err := fsx.OpenFS(w.dir())
	if err != nil {
		t.Fatal(err)
	}
	wr := &fsx.Writer{FS: inner}
	env := w.env("")
	env.In = &rvTyped{w: w.cgW}
	in := ceremony.RunIn{Writer: wr, Env: env}
	w.ride(&in)
	_, err = ceremony.Run(w.ctx, in)
	_ = wr.Close()
	if err != nil {
		t.Fatalf("the revocation: %v\n%s", err, w.console)
	}
	w.ride = w.inputs
	w.clean("after the revocation")
	w.says(w.console.String(), "stays in AWS KMS as "+arn, "take that role away from the workflow", "take the entry "+csName+" out of signing_keys in ritueel.yaml")
	if strings.Contains(w.console.String(), "want/delegations/") {
		t.Errorf("the words name a delegation file:\n%s", w.console)
	}
	if len(w.world.Calls()) == 0 || w.world.Count("CreateKey") != 1 {
		t.Error("another key was made")
	}
	w.now = w.now.Add(time.Hour)
	if f := w.suFind(); !f.Nothing() {
		t.Errorf("something is due after the revocation: %v", f.Applies)
	}
}

// One ceremony makes one key. The entries are bound one after the other, each with a key of its own.
func TestTwoSigningKeysInTheCloudAreTwoCeremonies(t *testing.T) {
	w := csNew(t, csEntry(csName, "release"), csEntry("nightly", "night"))
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("the first: %v\n%s", err, w.console)
	}
	if len(p.Bindings.Subkeys) != 1 || p.Bindings.Subkeys[0].Delegation != "nightly" || !strings.Contains(string(p.JSON), "has a ceremony of its own") {
		t.Errorf("the first plan binds %+v", p.Bindings.Subkeys)
	}
	if p, _, err = w.planRun(); err != nil || p.Bindings.Subkeys[0].Delegation != csName {
		t.Fatalf("the second: %v\n%s", err, w.console)
	}
	w.clean("after both")
	if n := w.sbKeyring(); n != 2 || len(w.world.ARNs()) != 2 {
		t.Errorf("%d subkeys, the keys %v", n, w.world.ARNs())
	}
	if f := w.suFind(); !f.Nothing() {
		t.Errorf("something is due: %v", f.Applies)
	}
}

// What is wrong before the attempt is refused, and nothing is written and no key is made.
func TestASigningKeyInTheCloudIsRefusedBeforeTheAttempt(t *testing.T) {
	for name, c := range map[string]struct {
		set    func(*csW)
		reason string
	}{
		"the session of another role": {func(w *csW) { w.as = "release" }, string(cloudkms.CodeSession)},
		"a session that has ended":    {func(w *csW) { w.world.Expire(klRole("key-admin")) }, string(cloudkms.CodeSession)},
		"the session ends while the person reads": {func(w *csW) {
			w.onPIN = func() { w.world.Expire(klRole("key-admin")) }
		}, string(cloudkms.CodeSession)},
	} {
		t.Run(name, func(t *testing.T) {
			w := csNew(t)
			before := w.tree()
			c.set(w)
			_, _, err := w.planRun()
			cgRefused(t, name, err, c.reason)
			if got := w.tree(); len(got) != len(before) || w.world.Count("CreateKey") != 0 || w.rootSigns != 0 {
				t.Errorf("%d files, there were %d; %d keys", len(got), len(before), len(w.world.ARNs()))
			}
		})
	}
}

// stopsAndGoesOn runs the ceremony to a stop, holds the words of the stop and of close to what the account has, and runs it to its end. It returns
// the plan of the last run.
func (w *csW) stopsAndGoesOn(what string) *ceremony.PlanOut {
	t := w.t
	t.Helper()
	p, _, err := w.planRun()
	var stop *ceremony.StoppedError
	if !errors.As(err, &stop) {
		t.Fatalf("%s: the run did not stop: %v\n%s", what, err, w.console)
	}
	return w.goesOn(what, p, err)
}

func (w *csW) goesOn(what string, p *ceremony.PlanOut, stopped error) *ceremony.PlanOut {
	t := w.t
	t.Helper()
	if w.rootOpen {
		t.Errorf("%s: the root card was left open", what)
	}
	left := w.world.ARNs()
	folder := "history/" + p.Name + "/"
	stands := w.exists("requests/" + csName + "/" + csName + ".proof.json")
	if text := stopped.Error(); !pfPrintable(text) {
		t.Errorf("%s: the words are %q", what, text)
	} else if len(left) == 1 && !w.exists(folder+files.RecordFile) && !strings.Contains(text, left[0]) && !strings.Contains(text, "a key may stand in the account "+klAccount) {
		t.Errorf("%s: a key stands that the stop does not name: %s", what, text)
	}
	w.calm()
	w.now = w.now.Add(time.Hour)
	if w.exists(folder+files.AttemptFile) && !w.exists(folder+files.RecordFile) {
		out := w.close(p.Name)
		if out.code != 0 || !pfPrintable(strings.ReplaceAll(out.stderr, "\n", "")) {
			t.Fatalf("%s: close: %d %s %s", what, out.code, out.stdout, out.stderr)
		}
		switch {
		case len(left) == 0:
		case !strings.Contains(out.stderr, left[0]) && !strings.Contains(out.stderr, "a key may exist that is named nowhere here"):
			t.Errorf("%s: close does not name the key %s:\n%s", what, left[0], out.stderr)
		case stands && (!strings.Contains(out.stderr, "the next apply binds its key and makes no new key") || strings.Contains(out.stderr, "schedule its deletion")):
			t.Errorf("%s: close does not say that the request stands:\n%s", what, out.stderr)
		case !stands:
			w.says(out.stderr, "with the role "+klRole("key-deletion")+" and a waiting period of 30 days", "the audit trail", "makes a new one")
		}
		w.clean(what + ": after close")
	}
	f := w.suFind()
	if f.Nothing() { // the record was written before the stop
		w.clean(what + ": after the stop")
		return p
	}
	if len(left) > 0 && !stands && !strings.Contains(strings.Join(f.Notes, "\n"), klRole("key-deletion")) {
		t.Errorf("%s: the next apply does not name the key that is left: %q", what, f.Notes)
	}
	next, _, err := w.planRun()
	if err != nil {
		t.Fatalf("%s: apply again: %v\n%s", what, err, w.console)
	}
	w.clean(what + ": after apply again")
	want := len(left) + 1
	if stands {
		want = len(left)
		if next.MakesCloudKey() || next.CloudKey().KeyARN != left[0] {
			t.Errorf("%s: the next apply does not bind the key that stands: %+v", what, next.CloudKey())
		}
		w.says(w.console.String(), "no new key is made",
			"the history of this bundle says that the stopped ceremony "+p.Name+" made the key. If you did not stop this ceremony, do not confirm",
			"whoever can write in the bundle can write such a history, and ritueel cannot see that",
			"look in the audit trail of the account before you confirm. The trail can be some minutes late",
			"it must show one CreateKey for "+left[0]+", by the role "+klRole("key-admin"),
			"it must show exactly one Sign with the key, by that role in that ceremony, and none by anybody else",
			"when it shows anything else, do not confirm. Take the folder requests/"+csName+"/ away: the next apply makes a key of its own",
			csAudit(left[0]), "in the ceremony "+p.Name)
	}
	if got := w.world.ARNs(); len(got) != want {
		t.Errorf("%s: the account has %v, there were %v", what, got, left)
	}
	if n := w.sbKeyring(); n != 1 {
		t.Errorf("%s: the published key has %d subkeys", what, n)
	}
	w.releases(w.record(next.Name).CloudSigningKey.KeyARN, w.record(next.Name).Requests[0].Key)
	return next
}

// A stop at each call to the service, before it and after it: at most one key is made, it is named, and the next apply comes to its end.
func TestTheBirthOfASigningKeyStopsAtEachCall(t *testing.T) {
	for _, action := range []string{"CreateKey", "DescribeKey", "GetPublicKey", "Sign", "PutKeyPolicy", kmstest.SignDryRun, "GetKeyPolicy", "ListGrants", "ListResourceTags"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, done %v", action, after), func(t *testing.T) {
				w := csNew(t)
				w.world.Fail(kmstest.Fault{Action: action, After: after, Times: 1})
				p, _, err := w.planRun()
				var stop *ceremony.StoppedError
				switch {
				case err == nil: // a read that fails once is made again
					w.clean("after the run")
					if len(w.world.ARNs()) != 1 {
						t.Errorf("the account has %v", w.world.ARNs())
					}
				case !errors.As(err, &stop) || stop.Step != ceremony.StepCloudKeys:
					t.Errorf("the run: %v", err)
				default:
					if w.rootSigns != 0 || w.world.Count("CreateKey") != 1 {
						t.Errorf("%d signatures of the root card, %d keys asked for", w.rootSigns, w.world.Count("CreateKey"))
					}
					w.goesOn(action, p, err)
				}
			})
		}
	}
}

// The service shows the final key policy and still lets the admin role sign. The root card signs nothing until it no longer does, and the stop names the
// key when that does not come.
func TestTheRootCardWaitsUntilTheAdminRoleSignsNoMore(t *testing.T) {
	t.Run("it comes late", func(t *testing.T) {
		w := csNew(t)
		w.world.Lag.Effect = 5
		if _, _, err := w.planRun(); err != nil {
			t.Fatalf("the ceremony: %v\n%s", err, w.console)
		}
		if n := w.world.Count(kmstest.SignDryRun); n != 10 || w.rootSigns != 1 {
			t.Errorf("%d trials, %d signatures of the root card", n, w.rootSigns)
		}
		w.clean("a policy that works late")
	})
	t.Run("it does not come", func(t *testing.T) {
		w := csNew(t)
		w.world.Lag.Effect = 1 << 20
		p, _, err := w.planRun()
		var stop *ceremony.StoppedError
		if !errors.As(err, &stop) || stop.Step != ceremony.StepCloudKeys || w.rootSigns != 0 {
			t.Fatalf("the run: %v, %d signatures of the root card", err, w.rootSigns)
		}
		w.says(err.Error(), "the admin role still signs with the key", w.world.ARNs()[0])
		w.world.Lag.Effect = 0
		w.goesOn("a policy that does not work", p, err)
	})
}

// A key, a policy or tags that are not those of the plan: the root card signs nothing.
func TestTheRootCardDoesNotSignForAnotherSigningKey(t *testing.T) {
	for name, set := range map[string]func(w *csW){
		"another public key": func(w *csW) {
			reads := 0
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				w.t.Fatal(err)
			}
			other, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
			if err != nil {
				w.t.Fatal(err)
			}
			w.wrap = func(c *kmstest.Client) cloudkms.SigningAdminAPI {
				return kmstest.Lying{Client: c, Public: func(der []byte) []byte {
					if reads++; reads < 2 {
						return der
					}
					return other
				}}
			}
		},
		"another policy": func(w *csW) {
			w.wrap = func(c *kmstest.Client) cloudkms.SigningAdminAPI {
				return kmstest.Lying{Client: c, AfterPolicy: func() {
					w.world.Change(w.world.ARNs()[0], func(k *kmstest.Key) { k.Policy = strings.ReplaceAll(k.Policy, klRole("release"), klRole("someone")) })
				}}
			}
		},
		"another tag": func(w *csW) {
			w.wrap = func(c *kmstest.Client) cloudkms.SigningAdminAPI {
				return kmstest.Lying{Client: c, AfterPolicy: func() {
					w.world.Change(w.world.ARNs()[0], func(k *kmstest.Key) { k.Tags[cloudkms.TagRoot] = "C" })
				}}
			}
		},
		"a grant": func(w *csW) {
			w.wrap = func(c *kmstest.Client) cloudkms.SigningAdminAPI {
				return kmstest.Lying{Client: c, AfterPolicy: func() {
					w.world.Change(w.world.ARNs()[0], func(k *kmstest.Key) { k.Grants = []string{klRole("someone")} })
				}}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := csNew(t)
			set(w)
			p, _, err := w.planRun()
			var stop *ceremony.StoppedError
			if !errors.As(err, &stop) || stop.Step != ceremony.StepCloudKeys || w.rootSigns != 0 {
				t.Fatalf("the run: %v, %d signatures of the root card", err, w.rootSigns)
			}
			if w.exists("requests/" + csName) {
				t.Error("the request of a key that was refused stands")
			}
			w.goesOn(name, p, err)
		})
	}
}

// The key of a finished request is read again for the plan of the next apply, and again right before the main key signs. A key that was changed in
// between is not bound.
func TestTheKeyOfAStandingRequestIsHeldToItsBirth(t *testing.T) {
	stopped := func(t *testing.T) *csW {
		w := csNew(t)
		w.cards[0].NoTouch()
		p, _, err := w.planRun()
		if err == nil {
			t.Fatal("the root card signed")
		}
		if !strings.Contains(err.Error(), "the next apply binds this key and makes no new one") {
			t.Errorf("the words: %v", err)
		}
		w.calm()
		w.now = w.now.Add(time.Hour)
		if out := w.close(p.Name); out.code != 0 {
			t.Fatalf("close: %s", out.stderr)
		}
		return w
	}
	t.Run("a missed touch", func(t *testing.T) {
		w := csNew(t)
		w.cards[0].NoTouch()
		w.stopsAndGoesOn("a missed touch")
		if len(w.world.ARNs()) != 1 || w.world.Count("Sign") != 2 { // the back signature and the release
			t.Errorf("the account has %v, %d signatures", w.world.ARNs(), w.world.Count("Sign"))
		}
	})
	change := func(w *csW, f func(*kmstest.Key)) { w.world.Change(w.world.ARNs()[0], f) }
	for name, c := range map[string]func(*csW){
		"another signer": func(w *csW) {
			change(w, func(k *kmstest.Key) { k.Policy = strings.ReplaceAll(k.Policy, klRole("release"), klRole("someone")) })
		},
		"another tag": func(w *csW) { change(w, func(k *kmstest.Key) { k.Tags[cloudkms.TagPurpose] = "x509-root" }) },
		"a grant":     func(w *csW) { change(w, func(k *kmstest.Key) { k.Grants = []string{klRole("someone")} }) },
		"no such key": func(w *csW) { w.world.Remove(w.world.ARNs()[0]) },
		"another signing role in ritueel.yaml": func(w *csW) {
			w.write("ritueel.yaml", strings.ReplaceAll(string(w.read("ritueel.yaml")), klRole("release"), klRole("night")))
		},
	} {
		t.Run("before the plan: "+name, func(t *testing.T) {
			w := stopped(t)
			before, signs, arn := w.tree(), w.rootSigns, w.world.ARNs()[0]
			c(w)
			_, _, err := w.plan()
			if err == nil {
				t.Fatal("the key is planned")
			}
			w.says(err.Error(), "Put the entry "+csName+" back as it was", "give the entry a new name in signing_keys", "let the role "+klRole("key-deletion")+" schedule the deletion of the key "+arn, "nothing was written")
			if got := w.tree(); len(got) != len(before) || w.rootSigns != signs || w.world.Count("CreateKey") != 1 {
				t.Errorf("something was done: %d files, there were %d", len(got), len(before))
			}
		})
	}
	t.Run("after the plan", func(t *testing.T) {
		w := stopped(t)
		signs := w.rootSigns
		w.now = w.now.Add(time.Second)
		p, found := w.mustPlan()
		change(w, func(k *kmstest.Key) { k.Policy = strings.ReplaceAll(k.Policy, klRole("release"), klRole("someone")) })
		if _, err := w.run(p, found); err == nil || w.rootSigns != signs || !strings.Contains(err.Error(), "give the entry a new name in signing_keys") {
			t.Errorf("the run: %v, %d signatures of the root card more", err, w.rootSigns-signs)
		}
	})
}

// A stop at every write of the run: the bundle is closed or whole, no key is without a name, and the next apply comes to its end.
func TestTheCeremonyOfASigningKeyStopsAtEachWrite(t *testing.T) {
	w := csNew(t)
	kept := qwSnapshot(t, w.root)
	if _, _, err := w.planRun(); err != nil {
		t.Fatalf("the whole run: %v", err)
	}
	writes := w.fsst.writes
	if writes < 10 {
		t.Fatalf("the run has %d writes", writes)
	}
	step := 1
	if testing.Short() {
		step = 5
	}
	now, cards := w.now, w.cards
	for at := 1; at <= writes; at += step {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			n := csOf(&mrW{cgW: cgAt(t, qwRestore(t, kept)), cards: cards})
			n.now = now
			n.fsst.kind, n.fsst.at, n.fsst.err = "write", at, errors.New("the disk is full")
			n.now = n.now.Add(time.Second)
			p, found := n.mustPlan()
			_, err := n.run(p, found)
			switch {
			case err == nil:
				n.clean("a write that may fail")
			case !n.exists("history/" + p.Name + "/" + files.AttemptFile):
				if n.world.Count("CreateKey") != 0 {
					t.Errorf("a key was made with no attempt: %v", err)
				}
			default:
				n.goesOn(fmt.Sprintf("write %d (%s)", at, n.fsst.fired), p, err)
			}
		})
	}
}

// check history holds the record to the plan and to the journal of births.
func TestTheHistoryHoldsTheRecordOfASigningKeyToItsPlan(t *testing.T) {
	w := csNew(t)
	p, _, err := w.planRun()
	if err != nil {
		t.Fatalf("the ceremony: %v\n%s", err, w.console)
	}
	path := "history/" + p.Name + "/" + files.RecordFile
	right := string(w.read(path))
	for name, c := range map[string]struct {
		change func(*files.Record)
		says   string
	}{
		"another role": {func(r *files.Record) {
			r.CloudSigningKey.RoleSession = strings.Replace(r.CloudSigningKey.RoleSession, "key-admin", "someone", 1)
		}, "another role than the admin role"},
		"another key": {func(r *files.Record) {
			other := strings.Replace(r.CloudSigningKey.KeyARN, ":key/", ":key/0a1b2c3d-1111-2222-3333-"+strings.Repeat("4455", 3), 1)[:len(r.CloudSigningKey.KeyARN)]
			r.CloudSigningKey.KeyARN, r.Requests[0].Evidence["key_arn"] = other, other
		}, "another key than the journal of births"},
	} {
		rec, err := files.ReadRecord([]byte(right))
		if err != nil {
			t.Fatal(err)
		}
		c.change(rec)
		data, err := rec.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		w.write(path, string(data))
		if out := w.cli("", "check", "history"); out.code != cli.ExitRefused || !strings.Contains(out.stderr, c.says) {
			t.Errorf("%s: %d %s", name, out.code, out.stderr)
		}
	}
	w.write(path, right)
	w.clean("the right record")
}

// A person's own key gets no signing key in the cloud.
func TestAPersonsKeyHasNoSigningKeyInTheCloud(t *testing.T) {
	w := cgNew(t)
	w.write("ritueel.yaml", string(w.read("ritueel.yaml"))+"signing_keys:\n"+csEntry(csName, "release"))
	if _, err := w.find(); err == nil || !strings.Contains(err.Error(), "signing_keys") {
		t.Errorf("find: %v", err)
	}
	out := w.cli("", "apply", "--plan-only")
	if out.code == 0 || !strings.Contains(out.stderr, "signing_keys") {
		t.Errorf("apply: %d %s", out.code, out.stderr)
	}
}

// The plan is saved, looked at, and run later: the run makes the same plan again.
func TestASavedPlanOfASigningKeyInTheCloudRuns(t *testing.T) {
	w := csNew(t)
	p, found := w.mustPlan()
	if w.sessions != 0 || len(w.world.Calls()) != 0 {
		t.Error("the plan of a new key asked the service")
	}
	if k := p.CloudKey(); k == nil || !p.MakesCloudKey() || p.MakesKeys() || !found.BindsCloudKey() || !found.MakesCloudKey() {
		t.Errorf("the plan says of its key: %+v", k)
	}
	w.save(p, found)
	w.now = w.now.Add(10 * time.Minute)
	if _, err := w.run(p, nil); err != nil {
		t.Fatalf("the saved plan: %v\n%s", err, w.console)
	}
	w.clean("after the saved plan")
	if want := fmt.Sprintf("%x", sha256.Sum256(p.JSON)); w.record(p.Name).PlanSHA256 != want || !slices.Equal(w.world.ARNs(), []string{w.record(p.Name).CloudSigningKey.KeyARN}) {
		t.Error("the record is of another plan or key")
	}
}
