package severaltest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
)

// RunRenewalPlan writes the completed ceremony of a plan of a renewal that the engine made for this bundle. It signs
// what the items of the plan say, with the code of renew.go and the test keys, and fails the test when a digest that
// was signed is not the digest that the plan shows, in its order. The plan file is the bytes given.
func (b *Bundle) RunRenewalPlan(planJSON []byte) {
	b.t.Helper()
	plan, err := files.ReadPlan(planJSON)
	plan = must(b, plan, err)
	if plan.Renewal == nil || plan.Root == nil || plan.TrustSequence == nil {
		b.t.Fatal("not the plan of a renewal")
	}
	if plan.LastRecordSHA256 != b.end {
		b.t.Fatalf("the plan follows the record %s, and the newest is %s", plan.LastRecordSHA256, b.end)
	}
	at, err := time.Parse(time.RFC3339, plan.CeremonyTime)
	at = must(b, at, err)
	k := b.keys[plan.Root.Label]
	key := b.read(k.own)
	// signatures are the packets made, and digests the SHA-256 of what each signs
	var digests, signatures, unused [][]byte
	signer := recorder{k.signer, &unused}
	issuer, err := openpgp.NewAdoptedIssuer(key, signer)
	issuer = must(b, issuer, err)
	var ext *openpgp.Extension
	var bindings []*openpgp.RenewedBinding
	var standbys []files.RenewalItem
	for _, item := range plan.Renewal.Items {
		ends, err := time.Parse(time.RFC3339, item.Ends)
		ends = must(b, ends, err)
		switch {
		case strings.HasPrefix(item.Object, "roots/"):
			p, err := openpgp.RenewalExtension(key, at, ends)
			p = must(b, p, err)
			ext, err = openpgp.ExtendAdopted(rand.Reader, issuer, p)
			ext = must(b, ext, err)
			for _, a := range ext.Additions() {
				signatures = append(signatures, a.Signature())
				d := a.PlannedDigest()
				digests = append(digests, d[:])
			}
		case strings.HasPrefix(item.Object, "vouches/"):
			standbys = append(standbys, item)
		default:
			binding, err := openpgp.RenewBinding(rand.Reader, issuer, key, openpgp.RenewBindingParams{CeremonyTime: at, Subkey: item.Key, Ends: ends, Extension: ext})
			bindings = append(bindings, must(b, binding, err))
			signatures = append(signatures, binding.Signature())
			d := binding.PlannedDigest()
			digests = append(digests, d[:])
		}
	}
	if ext != nil || len(bindings) > 0 {
		own, err := openpgp.MergeRenewal(k.own, ext, bindings...)
		k.own = must(b, own, err)
	}
	for _, item := range standbys {
		label := ""
		for l := range b.keys {
			if b.Fingerprint(l) == item.Key {
				label = l
			}
		}
		t := b.keys[label]
		issuerKey, target := b.read(k.own), b.read(t.own)
		is, err := openpgp.NewAdoptedIssuer(issuerKey, signer)
		is = must(b, is, err)
		p, err := openpgp.PlanCertification(issuerKey, target, openpgp.CertificationParams{CeremonyTime: at, UserIDs: []string{UserID}})
		p = must(b, p, err)
		certs, err := openpgp.Certify(rand.Reader, is, p)
		certs = must(b, certs, err)
		var mine []*openpgp.Certification
		for _, c := range t.certs {
			if c.Issuer() == key.Primary.Fingerprint {
				mine = append(mine, c)
			}
		}
		for i, st := range p.Certifications() {
			signatures = append(signatures, certs[i].Signature())
			digests = append(digests, st.TBSSHA256[:])
		}
		t.certs = append(t.certs, certs...)
		file, err := openpgp.CertificationFile(append(mine, certs...)...)
		b.vouches[personalset.VouchName(label, plan.Root.Label)] = must(b, file, err)
	}

	if len(digests) != len(plan.Signatures) || len(signatures) != len(plan.Signatures) {
		b.t.Fatalf("the plan has %d signatures, and %d digests and %d signatures were made", len(plan.Signatures), len(digests), len(signatures))
	}
	var journal []byte
	var recorded []any
	for i, entry := range plan.Signatures {
		planned, ok := entry.(map[string]any)
		if !ok {
			b.t.Fatalf("signature %d of the plan is no object", i+1)
		}
		if got := hex.EncodeToString(digests[i]); planned["tbs_sha256"] != got {
			b.t.Fatalf("signature %d: signed %s, and the plan shows %v", i+1, got, planned["tbs_sha256"])
		}
		sum := sha256.Sum256(signatures[i])
		signed := maps.Clone(planned)
		signed["signature_sha256"] = hex.EncodeToString(sum[:])
		recorded = append(recorded, signed)
		kind, _ := planned["kind"].(string)
		line, err := (&files.SignatureLine{At: plan.CeremonyTime, N: int64(i + 1), Kind: kind, Key: key.Primary.Fingerprint,
			SignatureSHA256: hex.EncodeToString(sum[:])}).Canonical()
		journal = append(append(journal, must(b, line, err)...), '\n')
	}

	b.made++
	b.sequence = *plan.TrustSequence
	artifacts := map[string][]byte{}
	set := "trust/" + personalset.SetName(b.sequence, files.Digest(b.full(b.published))) + "/"
	for _, label := range b.labels {
		cert := b.full(label)
		armoured, err := openpgp.ArmourPublicKey(cert)
		artifacts[set+b.Fingerprint(label)+".pgp"] = cert
		artifacts[set+b.Fingerprint(label)+".asc"] = must(b, armoured, err)
	}
	for name, data := range b.vouches {
		artifacts[set+personalset.VouchesDir+"/"+name] = b.swapped(data)
	}
	b.newestSet = strings.TrimSuffix(set, "/")
	listed := []files.FileRef{}
	for _, p := range slices.Sorted(maps.Keys(artifacts)) {
		listed = append(listed, files.FileRef{Path: p, SHA256: files.Digest(artifacts[p])})
		b.put(p, artifacts[p])
	}
	base := "history/" + plan.Ceremony + "/"
	attempt := files.Attempt{Version: 1, Ceremony: plan.Ceremony, PlanSHA256: files.Digest(planJSON), Root: plan.Root.Label}
	attemptBytes, err := attempt.Canonical()
	b.put(base+files.PlanFile, planJSON)
	b.put(base+files.AttemptFile, must(b, attemptBytes, err))
	for _, w := range plan.Wanted {
		data, err := os.ReadFile(filepath.Join(b.Dir, filepath.FromSlash(w.Path)))
		b.put(base+files.WantedDir+"/"+w.Path, must(b, data, err))
	}
	transcript := []byte(fmt.Sprintf("ceremony %d\n", b.made))
	b.put(base+files.TranscriptFile, transcript)
	b.put(base+files.SignaturesFile, journal)
	record := files.Record{Version: 1, Command: files.CommandApply, Outcome: files.OutcomeCompleted, Ceremony: plan.Ceremony,
		PrevRecordSHA256: b.end, Wanted: plan.Wanted, TranscriptSHA256: files.Digest(transcript), PlanSHA256: files.Digest(planJSON),
		Applied: plan.Applies, Root: plan.Root, Artifacts: listed, TrustSequence: b.sequence,
		Signatures: recorded, SignaturesSHA256: files.Digest(journal)}
	recordBytes, err := record.Canonical()
	recordBytes = must(b, recordBytes, err)
	b.put(base+files.RecordFile, recordBytes)
	b.end = files.Digest(recordBytes)
}
