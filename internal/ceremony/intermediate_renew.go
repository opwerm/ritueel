package ceremony

import (
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the renewal of an intermediate: a new certificate over the same key of the same delegation (record 0007,
// rule 17). The service is an outside requester, so it brings a request (rule 19), and because nothing under requests/ is
// ever replaced, the request of a renewal has a folder of another name. ritueel knows the delegation of such a folder by the
// key in it: an earlier ceremony signed that key for the delegation. A new key under the same delegation is not built; a
// new key is signed under a new delegation.
//
// A renewal revokes nothing: the certificate of before is valid until its own end.

// pastIntermediate is one intermediate that a completed ceremony signed.
type pastIntermediate struct {
	files.RecordRequest
	// at is the ceremony time, end the end of the certificate, and label the root key that signed it.
	at, end time.Time
	label   string
}

// pastIntermediates are the requests that the record of a completed ceremony holds, with the times of its plan.
func pastIntermediates(rec *files.Record, p *files.Plan) ([]pastIntermediate, bool) {
	at, err := time.Parse(time.RFC3339, p.CeremonyTime)
	if err != nil || p.Intermediate == nil || rec.Root == nil {
		return nil, false
	}
	end, err := time.Parse(time.RFC3339, p.Intermediate.ValidUntil)
	if err != nil {
		return nil, false
	}
	var out []pastIntermediate
	for _, q := range rec.Requests {
		out = append(out, pastIntermediate{RecordRequest: q, at: at, end: end, label: rec.Root.Label})
	}
	return out, true
}

// copyable reports whether the key of a request can be copied: nothing proved that it cannot (record 0002, rule 15; record
// 0024, rule 11).
func copyable(q files.RecordRequest) bool { return q.Plain || q.Store == files.StoreSoftware }

// requestKey is the SHA-256 of the public key of the certificate request in requests/<stem>/, or "" when there is none that
// reads. It decides only which delegation a folder of another name belongs to: the request is judged whole afterwards.
func requestKey(fsys fsx.FS, stem string) string {
	if !handoff.ValidStem(stem) {
		return ""
	}
	data, err := fsx.ReadFileMax(fsys, requestPath(stem, handoff.FileCSR), handoff.MaxFileSize)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return ""
	}
	key, err := pki.SPKISHA256(csr.PublicKey)
	if err != nil {
		return ""
	}
	return key
}

// pendingRequests are the folders under requests/ that no ceremony signed, by the delegation that each is for, in the order
// of the names. A folder with the name of a delegation is its own. Another one is for the delegation whose key it holds.
// A folder that belongs to none is in unknown.
func pendingRequests(fsys fsx.FS, delegations []*wanted.Delegation, requests []string, signed []pastIntermediate) (pending map[string][]string, unknown []string) {
	pending = map[string][]string{}
	for _, stem := range requests {
		if slices.ContainsFunc(signed, func(q pastIntermediate) bool { return q.Stem == stem }) {
			continue
		}
		if slices.ContainsFunc(delegations, func(d *wanted.Delegation) bool { return d.Name == stem }) {
			pending[stem] = append(pending[stem], stem)
			continue
		}
		key := requestKey(fsys, stem)
		i := slices.IndexFunc(signed, func(q pastIntermediate) bool { return key != "" && q.Key == key })
		if i < 0 {
			unknown = append(unknown, stem)
			continue
		}
		name := signed[i].DelegationName()
		if !slices.ContainsFunc(delegations, func(d *wanted.Delegation) bool { return d.Name == name }) {
			unknown = append(unknown, stem)
			continue
		}
		pending[name] = append(pending[name], stem)
	}
	for _, list := range pending {
		slices.SortFunc(list, strings.Compare)
	}
	return pending, unknown
}

// signedBefore holds a key to what the history says of it, at the time t, and returns the time of its first certificate: t
// itself for a key that none has signed. A key is signed under one delegation only. A key that can be copied, also once, is
// signed until three years after its first certificate (record 0002, rule 15; record 0024, rule 11).
func (a *askedIntermediate) signedBefore(key string, canCopy bool, t time.Time) (time.Time, error) {
	name := jsonset.EscapeExact("requests/" + a.stem)
	first := t
	for _, q := range a.signed {
		if q.Key != key {
			continue
		}
		if q.DelegationName() != a.delegation.Name {
			return first, refused(ReasonRequestRefused, "the request %s is for a key that this root signed already, for %s: a key is signed once under one name; make the request with a new key",
				name, jsonset.EscapeExact("requests/"+q.Stem))
		}
		if q.at.Before(first) {
			first = q.at
		}
		canCopy = canCopy || copyable(q.RecordRequest)
	}
	if !canCopy || !first.Before(t) {
		return first, nil
	}
	last, err := pki.AddMonths(first, pki.PlainSpanMonths)
	if err != nil {
		return first, ownErr(err, "the last day of signing for this key cannot be computed; nothing was written")
	}
	if t.After(last) {
		return first, refused(ReasonRequestRefused, "the request %s is refused: the first certificate for its key is of %s, and a key that can be copied is signed for %d months at most: "+
			"the service makes a new key, and that one is declared as a new delegation with a new name", name, timeText(first), pki.PlainSpanMonths)
	}
	return first, nil
}
