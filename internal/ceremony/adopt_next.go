package ceremony

import (
	"fmt"

	"ritueel.id/ritueel/internal/jsonset"
)

// KeepOriginalAdvice is said wherever a person could take a copy of the key for the whole of it: after an adoption, and after a restore check
// that did not pass. It is the one place of the sentence.
const KeepOriginalAdvice = "Keep the original key in your own OpenPGP program until a copy has passed the restore check."

// What every next step and plan says about keeping a changed bundle. An offline computer may have no git and keeps
// nothing when it is switched off, so the copy comes first and the commit later.
const (
	copyBundleWords  = "copy the bundle to another disk or stick now"
	commitLaterWords = "commit it when you are at a computer with git"
	keepBundleWords  = copyBundleWords + "; " + commitLaterWords
	// commitBundleStep is the next step of a change of the adopted key that writes no only copy.
	commitBundleStep = "Copy the bundle to another disk or stick now; " + commitLaterWords + ", in your own repository."
)

// The codes of the next steps after an adoption (record 0011, rule 6), in the order that they are printed and listed.
const (
	NextImportCertificate = "import-certificate"
	NextCopyKeyDirectory  = "copy-key-directory"
	NextCheckEachCopy     = "check-each-copy"
	NextKeepOriginal      = "keep-original"
	NextCommitBundle      = "commit-bundle"
	NextRunStatus         = "run-status"
	NextPublishOptional   = "publish-optional"
)

// NextKeepDigest is the next step after a change of the adopted key that an adoption says with the check of each copy: the new end of the history is
// written down apart from the bundle.
const NextKeepDigest = "keep-digest"

// NextCompareResult is the first step after a make of an encryption key under the published key.
const NextCompareResult = "compare-result"

// NextReturnCard is the last step after the visit of the standby's card: take the card back to its place.
const NextReturnCard = "return-card"

// standbyNextSteps are the next steps after the visit of the standby's card (record 0008, rule 39).
func standbyNextSteps(done *Done) []NextStep {
	armoured := done.TrustSet + "/" + done.Roots[0].OpenPGPFingerprint + ".asc"
	steps := []NextStep{
		{NextImportCertificate, fmt.Sprintf("Compare the result with the plan on a second device. Only then use the certificate of the standby key: %s in the bundle.", armoured)},
		{NextKeepDigest, fmt.Sprintf("Write down the digest of the newest record apart from the bundle, in place of the one before it: %s.", done.RecordSHA256)},
		{NextCommitBundle, commitBundleStep},
		{NextRunStatus, "ritueel status shows the keys and when they end."},
		{NextPublishOptional, fmt.Sprintf("Others do not need the standby key before it takes over, and ritueel keys publish does not send it. If you published it before, they still see its old end: ritueel keys publish --key %s sends it, or you upload %s from the bundle by hand.", jsonset.EscapeExact(done.Roots[0].Label), armoured)},
		{NextReturnCard, "Take the card of the standby key back to its place."},
	}
	if testKeyDone(done) {
		return testSteps(steps)
	}
	return steps
}

// changeNextSteps are the next steps after a change of the adopted key that completed: import the new certificate, keep the new digest, commit the
// bundle, run status, and publish by hand if wanted. The key directory did not change, so its copies are as good as they were.
func changeNextSteps(done *Done) []NextStep {
	steps := []NextStep{
		{NextImportCertificate, fmt.Sprintf("Import the new public certificate into your own OpenPGP program on each machine that signs: %s/%s.asc in the bundle.", done.TrustSet, done.Roots[0].OpenPGPFingerprint)},
		{NextKeepDigest, fmt.Sprintf("Write down the digest of the newest record apart from the bundle, in place of the one before it: %s. The key directory did not change, and its copies need no new check.", done.RecordSHA256)},
		{NextCommitBundle, commitBundleStep},
		{NextRunStatus, "ritueel status shows the key, its subkeys and when they end."},
		{NextPublishOptional, "Publishing is optional, and ritueel keys publish does it: a program that verifies what the new subkey signs needs this certificate, and you can also upload the file by hand."},
	}
	if testKeyDone(done) {
		return testSteps(steps)
	}
	return steps
}

// NextStep is one thing that a person does after an adoption or a change of the adopted key: a fixed code, for a script, and the words that are printed. The words hold
// nothing of the bundle but the name of the armoured certificate that the adoption wrote and the digest of the newest record.
type NextStep struct {
	Code string
	Text string
}

// adoptionNextSteps are the next steps after an adoption that completed, in the order of the page: import the certificate, copy the key
// directory twice, check each copy, keep the original, commit the bundle, run status, and publish by hand if wanted. The command line of the
// check names the digest of the newest record, the value that --expect-last takes, and leaves the two places as words in angle brackets.
func adoptionNextSteps(done *Done) []NextStep {
	// The armoured certificate is named exactly: the trust set folder, the fingerprint and .asc, which the adoption wrote.
	armoured := "the armoured certificate in the new trust set"
	if len(done.Roots) > 0 && done.Roots[0].OpenPGPFingerprint != "" && done.TrustSet != "" {
		armoured = done.TrustSet + "/" + done.Roots[0].OpenPGPFingerprint + ".asc"
	}
	steps := []NextStep{
		{NextImportCertificate, fmt.Sprintf("Import the public certificate into your own OpenPGP program: %s in the bundle.", armoured)},
		{NextCopyKeyDirectory, "Keep the key directory safe: make two copies of it, in different places."},
		{NextCheckEachCopy, fmt.Sprintf("Check each copy: ritueel check restore --key-dir <the copy> --expect-last %s --accept-not-run 3 --dir <the bundle>"+
			" (the 3 is accepted because the check of signed commits is not built yet). "+
			"Write this digest down apart from the bundle (a password manager or paper), not in the bundle's repository. "+
			"It is the end of the history now and changes with each later ceremony; use the newest one.", done.RecordSHA256)},
		{NextKeepOriginal, KeepOriginalAdvice},
		{NextCommitBundle, commitBundleStep},
		{NextRunStatus, "ritueel status shows when the key ends and when a copy was last checked."},
		{NextPublishOptional, "Publishing is optional, and ritueel keys publish does it: you can also upload the certificate file by hand."},
	}
	if testKeyDone(done) {
		return testSteps(steps)
	}
	return steps
}

// testKeyDone says whether the run was of a test key.
func testKeyDone(done *Done) bool { return len(done.Roots) > 0 && done.Roots[0].Test }

// testSteps are the next steps of a test key: the certificate is for a throwaway home of the OpenPGP program only,
// and nothing is published.
func testSteps(steps []NextStep) []NextStep {
	out := steps[:0]
	for _, s := range steps {
		switch s.Code {
		case NextPublishOptional:
			continue
		case NextImportCertificate:
			s.Text = "This is a TEST key: use a throwaway home of your OpenPGP program, never your own, and publish nothing. " + s.Text
		}
		out = append(out, s)
	}
	return out
}
