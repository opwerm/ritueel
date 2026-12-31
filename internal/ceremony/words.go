package ceremony

import (
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
)

// AcceptedLimit is the accepted limit of a software test root, printed in the plan in words before
// the confirmation (record 0005, rule 20). The words are Proposed. A record says limit_shown only
// when this text was printed in the run.
const AcceptedLimit = "A software root key is a file. Anyone who copies the file can sign as this root, and nothing records it. This is a TEST ONLY root: it is for rehearsals and tests, never for anything that others rely on."

// Words returns the plan in words, one string a line, printable ASCII, in this order: the ceremony
// name and time; the trust set it writes; what it applies, a line for each key; what it leaves out
// with the reason, or that it leaves out nothing; the number of signatures and that none can be fixed
// before the keys are born; the number of touches; the wanted files it used, each with the first
// eight characters of its digest; the accepted limit; and last the plan digest in 64 digits. Every
// text that is not fixed words goes through jsonset.EscapeExact, the digests too: a PlanOut that was
// made by hand and holds a line break in a digest prints no line break. A nil or zero PlanOut has no
// words.
func (p *PlanOut) Words() []string {
	if p == nil || p.Name == "" || p.SHA256 == "" {
		return nil
	}
	if p.Renews() {
		return p.renewalWords()
	}
	if p.renewsCompanyKey() {
		return p.companyRenewalWords()
	}
	if p.Adoption != nil {
		return p.adoptionWords()
	}
	if p.Bindings != nil {
		return p.bindingWords()
	}
	if p.CardRevocation != nil {
		return p.revocationWords()
	}
	if p.SubkeyChanges != nil {
		return p.namedWords()
	}
	if p.CardSetup != nil {
		return p.setupWords()
	}
	if p.CloudBirth != nil {
		return p.cloudWords()
	}
	if p.CompanyBirth != nil {
		return p.companyWords()
	}
	if p.companyAdd() != nil {
		return p.companyAddWords()
	}
	if p.RetiresCompanyKey() {
		return p.companyRetireWords()
	}
	if p.MainKeyBirth != nil {
		return p.mainKeyWords()
	}
	if p.CardAdoption != nil {
		return p.rootCardWords()
	}
	if p.CardSecretsAnswer != nil {
		return p.cardAnswerWords()
	}
	if p.EncryptionKey != nil {
		return p.encryptionWords()
	}
	if p.CardLoad != nil {
		return p.loadWords()
	}
	esc := jsonset.EscapeExact
	lines := []string{
		fmt.Sprintf("ceremony %s, made at %s, by ritueel %s (%s)", esc(p.Name), timeText(p.Time), esc(p.Program.Version), esc(p.Program.OSArch)),
		fmt.Sprintf("writes the first trust set, number %d", firstTrustSequence),
	}
	for _, b := range p.Births {
		lines = append(lines, fmt.Sprintf("make the X.509 root key %s: a software key in a file of the folder %s (%s), TEST ONLY", esc(b.Label), keydir.TestOnlyFolder, esc(b.Place)))
	}
	if len(p.LeavesOut) == 0 {
		lines = append(lines, "leaves out: nothing")
	}
	for _, l := range p.LeavesOut {
		lines = append(lines, fmt.Sprintf("leaves out %s: %s", esc(l.Object), jsonset.Escape(l.Reason)))
	}
	lines = append(lines,
		fmt.Sprintf("signatures: %d; none can be fixed before the keys are born, so each is derived from a key made in this ceremony", len(p.Signatures)),
		"touches: 0",
	)
	for _, w := range p.Wanted {
		lines = append(lines, fmt.Sprintf("wanted file %s, digest %s", esc(w.Path), esc(prefixOf(w.SHA256))))
	}
	lines = append(lines, "limit: "+AcceptedLimit, "plan digest "+esc(p.SHA256))
	return lines
}

// TestKeyWords says, in the plan of a test key of a person, that it is one (record 0005, rule 26). The words are
// Proposed.
const TestKeyWords = "THIS IS A TEST KEY (TEST ONLY): it is for rehearsals and tests, never for anything that others rely on. Do not publish it. Its subkeys go on a rehearsal card only."

// testKey reports whether the plan's root carries the test mark.
func (p *PlanOut) testKey() bool {
	return p != nil && p.Plan != nil && p.Plan.Root != nil && p.Plan.Root.Test
}

// The limits of a plan of a test key. A test may run on the workstation (record 0005, rule 26), so they do not ask for
// the offline system.
const (
	AcceptedTestAdoptionLimit = "A key that is a file can be copied. Anyone who copies the key file can sign as you, and nothing records it. This is a test key, so this ceremony may run on your workstation."
	AcceptedTestChangeLimit   = "The adopted key is a file. Anyone who copies the key file and learns its passphrase can sign as you, and nothing records it. This is a test key, so this ceremony may run on your workstation."
)

// limit is the limit that the words of the plan print: test for the plan of a test key, and other for any other plan.
func (p *PlanOut) limit(other, test string) string {
	if p.testKey() {
		return test
	}
	return other
}

// prefixOf is the first eight characters of a digest, or the whole text when it is shorter.
func prefixOf(digest string) string {
	if len(digest) < 8 {
		return strings.Clone(digest)
	}
	return digest[:8]
}
