//go:build linux || darwin

package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/cloudkms/kmstest"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
)

// A company's root in the cloud key service signs an intermediate and its CRL, against the made-up service. The kit is that of the birth and the
// renewal (kl), and the request that of the root cards (ci).

// klAsked is a born root in the cloud with a request for an intermediate, three months after the birth, when no renewal is due.
func klAsked(t *testing.T, certificateOnly bool) (*klW, *requesttest.Request, time.Time) {
	t.Helper()
	w, _ := klBorn(t, certificateOnly)
	cbWrite(t, w.dir, "ritueel.yaml", strings.Replace(klSettings("A", certificateOnly), "stores: [piv,", "stores: [software, piv,", 1))
	request := requesttest.New(t, ciStem, ciName)
	request.Write(t, w.dir, "x509", ciName)
	return w, request, aoClock.AddDate(0, 3, 0)
}

func TestCloudRootSignsAnIntermediateAndItsCRL(t *testing.T) {
	for name, only := range map[string]bool{"both keys": false, "certificate root": true} {
		t.Run(name, func(t *testing.T) {
			w, request, now := klAsked(t, only)
			renewal := 3
			if only {
				renewal = 2
			}
			plan, found, err := w.plan(now)
			if err != nil {
				t.Fatal(err)
			}
			if !plan.SignsInCloud() || !plan.SignsIntermediate() || plan.Plan.Touches != 0 {
				t.Errorf("the plan: %+v", plan.Plan)
			}
			words := strings.Join(plan.Words(), "\n")
			for _, want := range []string{"for the service mesh, from the request requests/mesh", "DNS names that it may sign for: " + ciName, "the CRL of the key A", ciCert, ciSaid} {
				if !strings.Contains(words, want) {
					t.Errorf("the words lack %q", want)
				}
			}
			signed := w.world.Count("Sign")
			done, err := w.apply(now, plan, found.Wanted, klRun{})
			if err != nil {
				t.Fatalf("%v\n%s", err, w.console.String())
			}
			if n := w.world.Count("Sign") - signed; n != renewal+2 || done.TrustSequence != 2 || w.clean() != 2 {
				t.Errorf("%d signatures, %+v", n, done)
			}
			for _, word := range []string{"root card", "touch", "PIN"} {
				if text := words + w.console.String(); strings.Contains(text, word) {
					t.Errorf("the ceremony speaks of a %s:\n%s", word, text)
				}
			}
			rec := w.record(done.Ceremony)
			if rec.CloudRoot == nil || len(rec.Requests) != 1 || rec.Requests[0].Key != plan.Plan.Intermediate.Key {
				t.Errorf("the record: %+v", rec)
			}
			// OpenSSL takes a leaf inside the names, with the CRL of the root
			crl := w.read(done.TrustSet + "/crl-A.pem")
			for name, takes := range map[string]bool{"a." + ciName: true, "a.example.net": false} {
				if err := request.OpenSSLTakesLeaf(t, name, w.read(ciCert), w.read(done.TrustSet+"/ca-bundle.pem"), crl, now.Add(time.Hour)); (err == nil) != takes {
					t.Errorf("a leaf for %s: %v", name, err)
				}
			}
			// the plan is used, and there is nothing to do
			if _, err := w.apply(now.Add(time.Hour), plan, found.Wanted, klRun{}); err == nil {
				t.Error("the plan ran a second time")
			}
			again, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, w.dir), Now: cwEnv(now.Add(time.Hour)).Now})
			if err != nil || !again.Nothing() || again.SignsInCloud() {
				t.Errorf("after it: %+v, %v", again, err)
			}

			// from now on every renewal signs the CRL again. The intermediate is due then too, and no new request of its service is there, so
			// the renewal goes on only without its name (record 0007, rule 19).
			signed = w.world.Count("Sign")
			if _, _, err := w.plan(now.AddDate(0, 10, 0)); !slices.Equal(ciReasons(err), []string{ceremony.ReasonRequestMissing}) || w.world.Count("Sign") != signed {
				t.Fatalf("a renewal without the request: %v", err)
			}
			w.allow = []string{ciStem}
			next, err := w.run(now.AddDate(0, 10, 0), klRun{})
			if err != nil {
				t.Fatal(err)
			}
			if n := w.world.Count("Sign") - signed; n != renewal+1 || bytes.Equal(w.read(next.TrustSet+"/crl-A.pem"), crl) || w.clean() != 3 {
				t.Errorf("the renewal after it: %d signatures", n)
			}
			if rec := w.record(next.Ceremony); len(rec.WithoutRequests) != 1 || rec.CloudRoot == nil {
				t.Errorf("the record of a renewal without the request: %+v", rec)
			}
			if n := listSubjects(t, w.dir); n != 3 {
				t.Errorf("%d root lists in the records of a birth, an intermediate and a renewal", n)
			}
			if r, _, findings := csRun(t, w.dir, now.AddDate(0, 10, 1)); r.Company == nil || !r.Company.State.Cloud || len(findings) != 0 {
				t.Errorf("status: %+v %q", r.Company, findings)
			}
		})
	}
}

// The renewal of an intermediate under a root in the cloud key service: the service brings a new request over the same key.
func TestCloudRootRenewsAnIntermediate(t *testing.T) {
	w, request, now := klAsked(t, true)
	if _, err := w.run(now, klRun{}); err != nil {
		t.Fatal(err)
	}
	old := slices.Clone(w.read(ciCert))

	// the name of --allow-missing is for a renewal that is planned
	w.allow = []string{ciStem}
	var usage *ceremony.UsageError
	if _, _, err := w.plan(now.Add(time.Hour)); !errors.As(err, &usage) {
		t.Errorf("--allow-missing where nothing is due: %v", err)
	}
	w.allow = nil

	later := now.AddDate(0, 10, 0)
	cbWrite(t, w.dir, "requests/"+ciNext+"/"+ciNext+".csr.pem", string(request.CSR))
	cbWrite(t, w.dir, "requests/"+ciNext+"/"+ciNext+".proof.json", string(request.Proof))
	plan, found, err := w.plan(later)
	if err != nil {
		t.Fatal(err)
	}
	if words := strings.Join(plan.Words(), "\n"); !plan.SignsInCloud() || !plan.SignsIntermediate() || !strings.Contains(words, "this renews an intermediate") {
		t.Errorf("the plan:\n%s", words)
	}
	signed := w.world.Count("Sign")
	done, err := w.apply(later, plan, found.Wanted, klRun{})
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if n := w.world.Count("Sign") - signed; n != 4 || w.clean() != 3 || !bytes.Equal(old, w.read(ciCert)) {
		t.Errorf("%d signatures, want 4, and the certificate of before stays", n)
	}
	for name, takes := range map[string]bool{"a." + ciName: true, "a.example.net": false} {
		err := request.OpenSSLTakesLeaf(t, name, w.read(ciNextCert), w.read(done.TrustSet+"/ca-bundle.pem"), w.read(done.TrustSet+"/crl-A.pem"), later.Add(time.Hour))
		if (err == nil) != takes {
			t.Errorf("a leaf for %s: %v", name, err)
		}
	}
}

// A plain request goes the same way: its limits are those of the wanted file, a person compares its key, and its answer is the certificate alone.
func TestCloudRootSignsAPlainRequest(t *testing.T) {
	w, _, now := klAsked(t, true)
	if err := os.RemoveAll(filepath.Join(w.dir, "requests", ciStem)); err != nil {
		t.Fatal(err)
	}
	request := requesttest.NewPlain(t, ciStem)
	request.Write(t, w.dir, "x509", ciName)
	plan, found, err := w.plan(now)
	if err != nil {
		t.Fatal(err)
	}
	in := plan.Plan.Intermediate
	if !plan.SignsInCloud() || in == nil || !in.Plain || in.SubjectKeyID == "" || plan.Plan.Touches != 0 {
		t.Fatalf("the plan: %+v", plan.Plan)
	}
	words := strings.Join(plan.Words(), "\n")
	for _, want := range []string{"no proof is beside it", "ritueel cannot check where this key lives.", in.Key, in.SubjectKeyID, "DNS names that it may sign for: " + ciName, "the CRL of the key A", ciCert} {
		if !strings.Contains(words, want) {
			t.Errorf("the words lack %q", want)
		}
	}

	// a proof that comes beside it after the yes stops the run before anything is signed
	signed := w.world.Count("Sign")
	cbWrite(t, w.dir, cp1Proof, "{}")
	if _, err := w.apply(now, plan, found.Wanted, klRun{}); err == nil || w.world.Count("Sign") != signed {
		t.Errorf("a request with a proof was signed as a plain one: %v", err)
	}
	if err := os.Remove(filepath.Join(w.dir, filepath.FromSlash(cp1Proof))); err != nil {
		t.Fatal(err)
	}

	done, err := w.apply(now, plan, found.Wanted, klRun{})
	if err != nil {
		t.Fatalf("%v\n%s", err, w.console.String())
	}
	if n := w.world.Count("Sign") - signed; n != 4 || w.clean() != 2 {
		t.Errorf("%d signatures, want 4", n)
	}
	for _, word := range []string{"root card", "touch", "PIN", ciSaid} {
		if text := words + w.console.String(); strings.Contains(text, word) {
			t.Errorf("the ceremony speaks of %s:\n%s", word, text)
		}
	}
	rec := w.record(done.Ceremony)
	if rec.CloudRoot == nil || len(rec.Requests) != 1 || !rec.Requests[0].Plain || len(rec.Requests[0].Artifacts) != 1 || rec.Requests[0].Artifacts[0].Path != ciCert {
		t.Errorf("the record: %+v", rec)
	}
	if _, err := os.Lstat(filepath.Join(w.dir, filepath.FromSlash(ciSaid))); err == nil {
		t.Error("a plain request got a result file")
	}
	for name, takes := range map[string]bool{"a." + ciName: true, "a.example.net": false} {
		err := request.OpenSSLTakesLeaf(t, name, w.read(ciCert), w.read(done.TrustSet+"/ca-bundle.pem"), w.read(done.TrustSet+"/crl-A.pem"), now.Add(time.Hour))
		if (err == nil) != takes {
			t.Errorf("a leaf for %s: %v", name, err)
		}
	}

	// the same key is signed once, and the renewal after it stands on this history
	again, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, w.dir), Now: cwEnv(now.Add(time.Hour)).Now})
	if err != nil || !again.Nothing() {
		t.Errorf("the same request again: %+v, %v", again, err)
	}
	w.allow = []string{ciStem}
	if _, err := w.run(now.AddDate(0, 10, 0), klRun{}); err != nil || w.clean() != 3 {
		t.Errorf("the renewal after it: %v", err)
	}
}

// What the judge of a request, the checks of the keys or the plan refuse is signed by nobody.
func TestCloudRootSignsNoIntermediateThatItMayNot(t *testing.T) {
	glass := func(w *klW) string { return w.record(w.firstCeremony()).CloudRoot.Keys[0].KeyARN }
	for name, c := range map[string]struct {
		change func(w *klW)
		code   string
	}{
		"names outside the delegation": {func(w *klW) {
			path, data := requesttest.New(w.t, ciStem, ciName).Delegation("x509", "other.example.org")
			cbWrite(w.t, w.dir, path, string(data))
		}, ceremony.ReasonRequestRefused},
		"an answer that stands": {func(w *klW) { cbWrite(w.t, w.dir, ciSaid, "{}") }, ceremony.ReasonAnswerStands},
		"a grant": {func(w *klW) {
			w.world.Change(glass(w), func(k *kmstest.Key) { k.Grants = []string{klRole("glass")} })
		}, string(cloudkms.CodeGrants)},
		"a session that ended": {func(w *klW) { w.world.Expire(klRole("ceremony")) }, string(cloudkms.CodeSession)},
	} {
		t.Run(name, func(t *testing.T) {
			w, _, now := klAsked(t, true)
			signed := w.world.Count("Sign")
			c.change(w)
			// the refusal of a request has the code of its fault too
			if _, _, err := w.plan(now); cvCode(err) != c.code && !strings.HasPrefix(cvCode(err), c.code+",") {
				t.Errorf("not the code %s: %v", c.code, err)
			}
			if w.world.Count("Sign") != signed || w.clean() != 1 {
				t.Error("signed or written")
			}
		})
	}

	t.Run("a policy or a request that changes after the plan", func(t *testing.T) {
		w, request, now := klAsked(t, true)
		plan, found, err := w.plan(now)
		if err != nil {
			t.Fatal(err)
		}
		signed := w.world.Count("Sign")
		cbWrite(t, w.dir, ciCSR, "\n"+string(request.CSR))
		if _, err := w.apply(now, plan, found.Wanted, klRun{}); err == nil {
			t.Error("another request was signed")
		}
		cbWrite(t, w.dir, ciCSR, string(request.CSR))
		w.klPolicy(glass(w), `"Sid": "Read"`, `"Sid": "Look"`)
		if _, err := w.apply(now, plan, found.Wanted, klRun{}); cvCode(err) != ceremony.ReasonPlanStale {
			t.Errorf("another policy: %v", err)
		}
		if w.world.Count("Sign") != signed || w.clean() != 1 {
			t.Error("signed or written")
		}
	})
}

// A run that stops at a signature or at a write can be closed and made again. An answer that was written is named, and taken out by hand.
func TestCloudRootStopsWhileItSignsAnIntermediate(t *testing.T) {
	run := func(t *testing.T, fault func(w *klW) klRun) {
		w, _, now := klAsked(t, true)
		_, err := w.run(now, fault(w))
		if err == nil {
			t.Fatal("the run ended well")
		}
		if strings.Contains(err.Error(), "touch") || strings.Contains(err.Error(), "root card") {
			t.Errorf("the error speaks of a card: %v", err)
		}
		if !w.stopped(err, 1) {
			w.clean()
			return
		}
		var stop *ceremony.StoppedError
		_ = errors.As(err, &stop)
		at := filepath.Join(w.dir, "history", stop.Ceremony)
		if _, err := os.Stat(filepath.Join(at, "attempt.json")); err != nil {
			return
		}
		if _, err := os.Stat(filepath.Join(at, "record.json")); err == nil {
			return
		}
		words := w.close(stop.Ceremony, now.Add(time.Minute))
		if strings.Contains(words, "root card") || strings.Contains(words, "touch") {
			t.Errorf("the close speaks of a card: %s", words)
		}
		w.clean()
		for _, name := range []string{ciCert, ciSaid} {
			file := filepath.Join(w.dir, filepath.FromSlash(name))
			if _, err := os.Stat(file); err != nil {
				continue
			}
			if !strings.Contains(words, "take "+name+" out of the bundle") {
				t.Errorf("%s is not named in %s", name, words)
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := w.run(now.Add(time.Hour), klRun{}); err != nil || w.clean() != 3 {
			t.Errorf("the ceremony after the close: %v", err)
		}
	}
	for _, after := range []bool{false, true} {
		for skip := range 4 {
			t.Run(fmt.Sprintf("signature %d %v", skip+1, after), func(t *testing.T) {
				t.Parallel()
				run(t, func(w *klW) klRun {
					w.world.Fail(kmstest.Fault{Action: "Sign", After: after, Skip: skip, Times: 1})
					return klRun{}
				})
			})
		}
	}
	dry := &qsFSState{kind: "write", err: errors.New("test: the disk is gone")}
	w, _, now := klAsked(t, true)
	if _, err := w.run(now, klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: dry} }}); err != nil {
		t.Fatal(err)
	}
	writes := 0
	for _, op := range dry.ops() {
		if strings.HasPrefix(op, "write ") {
			writes++
		}
	}
	for at := 1; at <= writes; at++ {
		t.Run(fmt.Sprintf("write %d", at), func(t *testing.T) {
			t.Parallel()
			run(t, func(*klW) klRun {
				st := &qsFSState{kind: "write", at: at, err: errors.New("test: the disk is gone")}
				return klRun{fsys: func(f fsx.FS) fsx.FS { return &qsFS{in: f, st: st} }}
			})
		})
	}
}

// The check of the history judges the keys of such a record as those of a renewal.
func TestCloudIntermediateHistorySpoiled(t *testing.T) {
	const record, plan = "history/ONE/record.json", "history/ONE/plan.json"
	w, _, now := klAsked(t, true)
	done, err := w.run(now, klRun{})
	if err != nil {
		t.Fatal(err)
	}
	klSpoiled(t, w, done.Ceremony, map[string]struct {
		want    string
		changes []klChange
	}{
		"a session of another role": {"its cloud_root names a session of another role", []klChange{{record, "assumed-role/ceremony/", "assumed-role/other/"}}},
		"not the keys of the plan":  {"its cloud_root does not hold the keys of its plan", []klChange{{record, "mrk-KEY", "mrk-OTHER"}}},
		"another key":               {"names another key or replica of the purpose x509-root than the ceremony before it", []klChange{{plan, "mrk-KEY", "mrk-OTHER"}, {record, "mrk-KEY", "mrk-OTHER"}}},
		"another CRL":               {"the CRL of its root is not one that its root signed", []klChange{{done.TrustSet + "/crl-A.pem", "-----BEGIN X509 CRL-----\n", "-----BEGIN X509 CRL-----\nAAAA"}}},
	})
}

// A root in the cloud key service has one key, so revoke has none that could sign the list without it: it says what is left to do by hand.
func TestCloudRootKeyIsNotRevokedByACommand(t *testing.T) {
	for name, only := range map[string]bool{"both keys": false, "certificate root": true} {
		t.Run(name, func(t *testing.T) {
			w, now := klBorn(t, only)
			if company, certificateOnly, err := ceremony.IsCompanyRoot(pfOpen(t, w.dir)); !company || certificateOnly != only || err != nil {
				t.Errorf("the bundle is of a company %v, of a certificate root %v, %v", company, certificateOnly, err)
			}
			before, signed := rvkFiles(t, w.dir), w.world.Count("Sign")
			w.console.Reset()
			for label, code := range map[string]string{"A": ceremony.ReasonLastRoot, "B": ceremony.ReasonNoBornKey} {
				writer := &fsx.Writer{FS: pfOpen(t, w.dir)}
				env := cwEnv(now)
				env.Out = ceremony.NewConsole(&w.console, &w.stdout)
				_, err := ceremony.RevokeCompany(context.Background(), ceremony.CompanyRevokeIn{Writer: writer, Env: env, Label: label,
					Reason: openpgp.Compromised, Removal: []byte("x"), Prompts: &cwW{}})
				// the command asks this first, before a terminal or a file
				first := ceremony.RefuseCloudRevoke(context.Background(), writer, env.Out, label)
				_ = writer.Close()
				if cvCode(err) != code || cvCode(first) != code {
					t.Errorf("%s: not the code %s: %v, %v", label, code, err, first)
				}
			}
			text := w.console.String()
			if !strings.Contains(text, "this root has one key, in AWS KMS") || strings.Contains(text, "card") || strings.Contains(text, "keyring") == only {
				t.Errorf("what is left to do: %s", text)
			}
			if !maps.Equal(before, rvkFiles(t, w.dir)) || w.world.Count("Sign") != signed {
				t.Error("signed or written")
			}
		})
	}
}
