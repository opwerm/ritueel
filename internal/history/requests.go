package history

import (
	"crypto/sha256"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The two files of each request that a record holds. They stand under requests/, where a later
// ceremony may replace them, so only the newest record that names a request is held to them.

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

// noteRequests keeps what the record that was read last says of its requests. The files are
// checked after the chain is walked, because only the chain says which record is the newest. The
// entries are bounded by [MaxFileReads].
func (ck *checker) noteRequests(rec *files.Record) error {
	if len(ck.requests)+len(rec.Requests) > ck.rd.fileReads {
		return fmt.Errorf("%w: the records hold more than %d requests", ErrTooMuch, ck.rd.fileReads)
	}
	for _, r := range rec.Requests {
		request, proof := r.Files()
		ck.requests = append(ck.requests, requestWant{rec: len(ck.recs) - 1, stem: r.Stem, request: request, proof: proof})
	}
	return nil
}

// requestFiles holds the two files of each request to the newest record that names it: the one
// furthest along the chain. A record that is not on the chain counts as older than every record
// that is. Records at the same place, which only a fork has, are all held.
func (ck *checker) requestFiles() error {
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
	seen := map[[sha256.Size]byte]struct{}{}
	for _, w := range ck.requests {
		if place(w) != newest[w.stem] {
			continue
		}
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
