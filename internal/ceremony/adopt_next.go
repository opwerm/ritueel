package ceremony

import (
	"fmt"
)

// KeepOriginalAdvice is said wherever a person could take a copy of the key for the whole of it: after an adoption, and after a restore check
// that did not pass. It is the one place of the sentence.
const KeepOriginalAdvice = "Keep the original key in your own OpenPGP program until a copy has passed the restore check."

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

// NextStep is one thing that a person does after an adoption: a fixed code, for a script, and the words that are printed. The words hold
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
	return []NextStep{
		{NextImportCertificate, fmt.Sprintf("Import the public certificate into your own OpenPGP program: %s in the bundle.", armoured)},
		{NextCopyKeyDirectory, "Keep the key directory safe: make two copies of it, in different places."},
		{NextCheckEachCopy, fmt.Sprintf("Check each copy: ritueel check restore --key-dir <the copy> --expect-last %s --accept-not-run 3 --dir <the bundle>"+
			" (the 3 is accepted because the check of signed commits is not built yet). "+
			"Write this digest down apart from the bundle (a password manager or paper), not in the bundle's repository. "+
			"It is the end of the history now and changes with each later ceremony; use the newest one.", done.RecordSHA256)},
		{NextKeepOriginal, KeepOriginalAdvice},
		{NextCommitBundle, "Commit the bundle in your own repository."},
		{NextRunStatus, "ritueel status shows when the key ends and when a copy was last checked."},
		{NextPublishOptional, "Publishing is optional and not built into the tool yet: you can upload the certificate file by hand."},
	}
}
