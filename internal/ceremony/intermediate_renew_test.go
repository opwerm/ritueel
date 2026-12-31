//go:build linux || darwin

package ceremony_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/requesttest"
)

// The tests of the renewal of an intermediate: the service brings a new request over the same key in a folder of another
// name. The names start with ci.

const (
	ciNext     = "mesh-2027"
	ciNextCert = "requests/mesh-2027/mesh-2027.cert.pem"
)

// again puts the request of r into the folder of the stem, as a service that renews brings it.
func (w *ciW) again(stem string, r *requesttest.Request) {
	w.t.Helper()
	dir := "requests/" + stem + "/" + stem
	w.put(dir+".csr.pem", r.CSR)
	if !r.Plain() {
		w.put(dir+".proof.json", r.Proof)
	}
}

func (w *ciW) certAt(name string) *x509.Certificate {
	w.t.Helper()
	block, _ := pem.Decode(w.read(name))
	if block == nil {
		w.t.Fatalf("%s is no PEM", name)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func TestCiAnIntermediateIsRenewed(t *testing.T) {
	for name, born := range map[string]func(*testing.T) *ciW{"with a proof": ciBorn, "plain": cp1Born} {
		t.Run(name, func(t *testing.T) {
			w := born(t)
			if _, err := w.sign(w.now, nil); err != nil {
				t.Fatal(err)
			}
			old := slices.Clone(w.read(ciCert))
			w.again(ciNext, w.request)

			later := w.now.AddDate(0, 9, 0)
			plan, found, err := w.try(later)
			if err != nil {
				t.Fatal(err)
			}
			done, err := w.runPlan(plan, found, later, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			said := w.console.String() + w.stdout.String()
			for _, want := range []string{"the service mesh, from the request requests/mesh-2027", "this renews an intermediate", "give the service mesh"} {
				if !strings.Contains(said, want) {
					t.Errorf("the words do not say %q", want)
				}
			}
			if strings.Contains(said, "revokes the cross") {
				t.Error("a renewal revoked something")
			}
			rec := w.record(done.Ceremony)
			if q := rec.Requests[0]; q.Stem != ciNext || q.Delegation == nil || *q.Delegation != ciStem {
				t.Errorf("the request of the record: %+v", q)
			}
			if string(w.read(ciCert)) != string(old) {
				t.Error("the certificate of before changed")
			}
			was, now := w.certAt(ciCert), w.certAt(ciNextCert)
			if !was.PublicKey.(*ecdsa.PublicKey).Equal(now.PublicKey) || !now.NotAfter.After(was.NotAfter) || was.NotAfter.Before(later) {
				t.Errorf("the keys or the ends: %v %v", was.NotAfter, now.NotAfter)
			}
			w.clean(3)

			after, err := w.find(later.Add(time.Hour), "", "")
			if err != nil || after.SignsIntermediate() {
				t.Errorf("after the renewal: %v %v", err, after.SignsIntermediate())
			}
		})
	}
}

func TestCiARenewalThatIsNotOne(t *testing.T) {
	base := ciBorn(t)
	if _, err := base.sign(base.now, nil); err != nil {
		t.Fatal(err)
	}
	later := base.now.AddDate(0, 9, 0)

	// a new key in a folder of another name belongs to no delegation: nothing is signed for it
	w := base.copied(t)
	w.again(ciNext, requesttest.New(t, ciNext, ciName))
	found, err := w.find(later, "", "")
	if err != nil || found.SignsIntermediate() {
		t.Errorf("a new key in another folder: %v %v", err, found.SignsIntermediate())
	}

	// of two new requests one is signed, and the other is said to wait
	w = base.copied(t)
	w.again(ciNext, w.request)
	w.again("mesh-2028", w.request)
	found, err = w.find(later, "", "")
	if err != nil || !found.SignsIntermediate() || !slices.ContainsFunc(found.LeavesOut, func(l ceremony.LeftOut) bool { return l.Object == "requests/mesh-2028" }) {
		t.Fatalf("two new requests: %v %v", err, found.LeavesOut)
	}
	if _, _, err := w.try(later); err != nil {
		t.Errorf("two new requests: %v", err)
	}
}
