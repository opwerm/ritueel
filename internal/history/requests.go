package history

import (
	"crypto/sha256"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The requests of a record must fit what the record says was bound. Their two files stand under
// requests/ and are held to the newest record that names the stem. Today no ceremony replaces a
// request, so one record names a stem; the rule for the newest is for a version that replaces one.

// The roles of the two files of a request.
const (
	roleRequest = "the request"
	roleProof   = "the proof of a request"
)

// requestWant is what one record says of the files of one request.
type requestWant struct {
	rec            int // the place of the record in checker.recs
	stem           string
	request, proof files.FileRef
}

// noteRequests keeps what the record that was read last says of its requests, and finds
// record-invalid when they do not fit its changes. A record with no requests passes. The files are
// checked after the chain is walked, because only the chain says which record is the newest. The
// entries are bounded by [MaxFileReads].
func (ck *checker) noteRequests(rec *files.Record) error {
	if rec.Requests == nil {
		return nil
	}
	if len(ck.requests)+len(rec.Requests) > ck.rd.fileReads {
		return fmt.Errorf("%w: the records hold more than %d requests", ErrTooMuch, ck.rd.fileReads)
	}
	at := len(ck.recs) - 1
	changes, err := rec.Changes()
	if err == nil {
		err = files.CheckRequestsFit(changes, rec.Requests)
	}
	if err != nil {
		ck.col.add(RecordInvalid, "history/"+ck.recs[at].folder+"/"+files.RecordFile, err.Error())
	}
	for _, r := range rec.Requests {
		request, proof := r.Files()
		ck.requests = append(ck.requests, requestWant{rec: at, stem: r.Stem, request: request, proof: proof})
	}
	return nil
}

// newestRequests are the entries of the newest record that names each stem: the one furthest along
// the chain. A record that is not on the chain counts as older than every record that is. Records
// at the same place, which only a fork has, are all kept.
func (ck *checker) newestRequests() []requestWant {
	place := func(w requestWant) int {
		d := ck.recs[w.rec].digest
		if !ck.onChain[d] {
			return -1
		}
		return ck.depth[d]
	}
	newest := map[string]int{}
	for _, w := range ck.requests {
		if at, ok := newest[w.stem]; !ok || place(w) > at {
			newest[w.stem] = place(w)
		}
	}
	var out []requestWant
	for _, w := range ck.requests {
		if place(w) == newest[w.stem] {
			out = append(out, w)
		}
	}
	return out
}

// requestFiles holds the two files of each request to the newest record that names it.
func (ck *checker) requestFiles() error {
	seen := map[[sha256.Size]byte]struct{}{}
	for _, w := range ck.newestRequests() {
		folder := ck.recs[w.rec].folder
		if err := ck.expect(seen, folder, roleRequest, w.request.Path, w.request.SHA256); err != nil {
			return err
		}
		if err := ck.expect(seen, folder, roleProof, w.proof.Path, w.proof.SHA256); err != nil {
			return err
		}
	}
	return nil
}
