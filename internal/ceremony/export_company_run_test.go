package ceremony

import (
	"maps"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/personalstate"
)

// CaptureCompanyBundle keeps the run that puts its bundle together. refusals changes one thing of what that run holds at a time, puts the bundle
// together again and returns the error of each change.
func CaptureCompanyBundle() (refusals func() map[string]error, restore func()) {
	old := companyBundled
	var s *companyRun
	companyBundled = func(r *companyRun) { s = r }
	refusals = func() map[string]error {
		companyBundled = old
		out := map[string]error{}
		try := func(name string, change func()) {
			keys, signed, made := slices.Clone(s.keys.Keys), maps.Clone(s.signed), slices.Clone(s.made.Files)
			change()
			_, _, out[name] = s.bundleFiles()
			s.keys.Keys, s.signed, s.made.Files = keys, signed, made
		}
		a, b := s.birth.Keys[0].Label, s.birth.Keys[1].Label
		at := func(label, purpose string) *CompanyKeyMade {
			return &s.keys.Keys[slices.IndexFunc(s.keys.Keys, func(k CompanyKeyMade) bool { return k.Label == label && k.Purpose == purpose })]
		}
		other := func(label, kind string) func() {
			return func() { s.signed[[3]string{label, kind, ""}] = digestHex([]byte("another")) }
		}
		try("nothing", func() {})
		try("self-signature", other(b, kindPrimarySelf))
		try("certificate", other(a, kindRootCertificate))
		try("removal", other(a, kindRootRemoval))
		try("list", other(b, kindRootList))
		try("attestation of another key", func() { at(a, port.PurposeX509Root).Attestation = at(b, port.PurposeX509Root).Attestation })
		try("attestation of another card", func() { at(a, port.PurposeOpenPGPPrimary).Signer = at(b, port.PurposeOpenPGPPrimary).Signer })
		try("no evidence", func() { at(a, port.PurposeOpenPGPPrimary).Evidence = nil })
		try("no evidence of the first", func() { at(a, port.PurposeX509Root).Evidence = nil })
		try("a recovery file without its attestation", func() { at(b, port.PurposeBackupRecovery).Checked = false })
		try("an attestation without its recovery file", func() {
			s.made.Files = slices.DeleteFunc(s.made.Files, func(f CompanyFile) bool { return f.Path == recoveryPath(b) })
		})
		return out
	}
	return refusals, func() { companyBundled = old }
}

// SetCompanyLeftBy gives what a closed birth may have left on the cards, which no code reads yet, and returns what puts it back.
func SetCompanyLeftBy(left func(closes *files.Closes) []personalstate.HalfBornSlot) func() {
	old := companyLeftBy
	companyLeftBy = func(_ fsx.FS, closes *files.Closes) ([]personalstate.HalfBornSlot, error) { return left(closes), nil }
	return func() { companyLeftBy = old }
}
