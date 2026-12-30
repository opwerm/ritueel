package handoff

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
)

// ErrHasProof is wrapped by the error of [LoadPlainRequest] when a proof file, or another file of a request that needs a
// proof, is beside the certificate request. The request is then one of version 1 of the contract: it goes through
// [LoadRequest] and [Checker.Check], and it is never read as a plain one, whatever its proof is worth (record 0024, rule 8).
var ErrHasProof = errors.New("handoff: the request has a proof file, so it is not a plain request")

// LoadPlainRequest reads `<stem>.csr.pem` of a plain request from the folder dir below root: a PKCS #10 request with no
// proof file beside it (record 0024, rule 2). It returns the content of the file, PEM or DER, for
// pki.ParsePlainRequestFile, and it judges nothing. It does not know whether the wanted file allows a plain request for
// this service: the caller asks that first. No command calls it yet.
//
// It hands over the bytes only when the folder can be listed and holds nothing that is or was a proof for this stem. Refused
// with [ErrHasProof] is a name of the stem that goes on with ".proof", in capitals or not and with anything after it, and the
// name of any other file of a request of version 1. What stands under the name does not count: a broken proof, an empty one,
// one that cannot be read, a link and a folder are all refused. So a proof that was damaged or renamed on the way does not
// turn its request into a plain one. A proof of another stem belongs to another request.
//
// Every other fault wraps [ErrLoad]: a stem that is not a stem, a folder or a file that is not there or cannot be read, a link
// on the way, and a file longer than [MaxFileSize]. The rules for the root are those of LoadRequest.
func LoadPlainRequest(root fsx.FS, dir, stem string) ([]byte, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: no root folder", ErrLoad)
	}
	if !ValidStem(stem) {
		return nil, fmt.Errorf("%w: the stem is not 1 to 63 lower-case letters, digits and hyphens that start with a letter or a digit", ErrLoad)
	}
	if !fs.ValidPath(dir) {
		return nil, fmt.Errorf("%w: the folder is not a path inside the root", ErrLoad)
	}
	entries, err := fsx.ReadDir(root, dir)
	if err != nil {
		return nil, fmt.Errorf("%w: the folder of the request: %w", ErrLoad, err)
	}
	for _, e := range entries {
		if needsProof(e.Name(), stem) {
			return nil, fmt.Errorf("%w: %+q", ErrHasProof, e.Name())
		}
	}
	data, err := fsx.ReadFileMax(root, path.Join(dir, stem+"."+FileCSR), MaxFileSize)
	if err != nil {
		return nil, fmt.Errorf("%w: %s.%s: %w", ErrLoad, stem, FileCSR, err)
	}
	return data, nil
}

// needsProof tells whether a name of the folder says that the request of the stem has, or had, a proof.
func needsProof(name, stem string) bool {
	suffix, ok := strings.CutPrefix(strings.ToLower(name), stem+".")
	if !ok {
		return false
	}
	if strings.HasPrefix(suffix, "proof") {
		return true
	}
	for _, s := range requestSuffixes {
		if s != FileCSR && suffix == s {
			return true
		}
	}
	return false
}
