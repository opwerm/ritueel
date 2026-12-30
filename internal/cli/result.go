package cli

import (
	"encoding/json"
	"io"
)

// OutputMode is the value of --output.
type OutputMode string

// The two values of --output.
const (
	// OutputText is the default: text for people.
	OutputText OutputMode = "text"
	// OutputJSON prints one JSON object on standard output when the command ends.
	OutputJSON OutputMode = "json"
)

// FormatVersion is the value of the "output" member: the version of the JSON format.
const FormatVersion = 1

// Result is the JSON object of --output json: the members of the section "Machine-readable
// output" in docs/reference/cli.md. Members for later commands are added there and here
// together, as pointers or slices with omitempty.
//
// A command returns a Result when it ended as it should, and sets Reasons, Warnings and its own
// members. A Result is never written with an "error" member: only a failed or a misused command
// has one, and it comes from the error that the command returns (see ExitFor and WithWarnings).
type Result struct {
	// Output is the version of this format, FormatVersion.
	Output int `json:"output"`
	// Command is the command word; empty when no command was named.
	Command string `json:"command"`
	// ExitCode is the exit code the command returns.
	ExitCode ExitCode `json:"exit_code"`
	// Outcome matches the exit code.
	Outcome Outcome `json:"outcome"`
	// Reasons are the codes of a refusal. The object of a refused command (the exit codes 3 and
	// 4) always has at least one, and no other object has any: either is a mistake of the
	// programmer, and Run panics (exit code 1) with a text that says so.
	Reasons []string `json:"reasons,omitempty"`
	// Warnings are the warnings of the command, one string for each, in the order given and with
	// a repeated one repeated. A warning does not change the exit code. The member is always
	// written, as [] when there is none (the member "warnings" of docs/reference/cli.md); a
	// command sets it only to give warnings, and never makes the empty list itself. Each warning
	// is also printed on standard error, in both output modes. A command that ends with an error
	// gives its warnings with WithWarnings instead: the Result of a command that returns an
	// error is not used.
	Warnings []string `json:"warnings"`
	// Error is a message for a person when the command failed or was misused, and only then: the
	// object of a refusal or of a command that was not confirmed has none (its message goes to
	// standard error alone). Run sets it from the error; a command does not.
	Error string `json:"error,omitempty"`
	// Checked names the bytes that a command checked and accepted, one entry for each file, in the
	// order the command names them (the member "checked" of docs/reference/cli.md): the files of an
	// accepted list, of a recovery pair, or of a sign release that signed; absent otherwise.
	Checked []CheckedFile `json:"checked,omitempty"`
	// PairLabel is the label of a recovery pair in software (the member "pair_label" of docs/reference/cli.md), of new
	// recovery-pair and check recovery-pair; absent otherwise.
	PairLabel string `json:"pair_label,omitempty"`
	// Again is true for an accepted list that is the list the host holds, byte for byte, coming
	// again (the member "again" of docs/reference/cli.md); the member is absent otherwise.
	Again bool `json:"again,omitempty"`
	// Wayback is true for a list accepted although check 6 or check 7 would have refused it: its
	// sequence is lower than the held list's, or equal to it with other content (the member
	// "wayback" of docs/reference/cli.md, record 0006, rule 53); the member is absent otherwise.
	Wayback bool `json:"wayback,omitempty"`
	// Checks are the nine checks of the hand-off contract, in order, with their results (the member
	// "checks" of docs/reference/cli.md, built by check request). The member is there when the command
	// reached a verdict, for the exit codes 0 and 3, and for the exit code 1 of a request in which a check
	// did not run and no error stopped the checks (see notJudged); it is absent otherwise.
	Checks []CheckState `json:"checks,omitempty"`
	// Ceremony is the name of the ceremony (the member "ceremony" of docs/reference/cli.md): the
	// folder history/CEREMONY/ of a plan or a run. It is there for apply and absent otherwise.
	Ceremony string `json:"ceremony,omitempty"`
	// Plan is the plan file, its digest and the eight characters a person types (the member "plan"
	// of docs/reference/cli.md); with apply --plan-only it is the result. Absent otherwise.
	Plan *PlanRef `json:"plan,omitempty"`
	// Record is the ceremony record that a run wrote (the member "record" of docs/reference/cli.md):
	// its path in the bundle and its digest. It is there for an apply that ran, and absent otherwise.
	Record *RecordRef `json:"record,omitempty"`
	// Artifacts are the files that the ceremony record lists, in the order of the record (the member
	// "artifacts" of docs/reference/cli.md), or the one signature file of sign release. It is there for an
	// apply that ran and a sign release that signed, and absent otherwise.
	Artifacts []ArtifactRef `json:"artifacts,omitempty"`
	// TrustSequence is the trust sequence of the trust set that the ceremony wrote (the member
	// "trust_sequence" of docs/reference/cli.md); absent when no trust set was written.
	TrustSequence int64 `json:"trust_sequence,omitempty"`
	// Roots are the root keys of the ceremony, in label order (the member "roots" of
	// docs/reference/cli.md). It is there for an apply that ran, and absent otherwise.
	Roots []RootRef `json:"roots,omitempty"`
	// DueUnderPublished and Retirement are of status for a bundle with several main keys, and absent otherwise.
	DueUnderPublished *DueRef        `json:"due_under_published,omitempty"`
	Retirement        *RetirementRef `json:"retirement,omitempty"`
	// Steps are the seven steps of check restore, in order, with their results (the member "steps"); absent otherwise.
	Steps []StepState `json:"steps,omitempty"`
	// Verdict is "passed" or "not-passed" for check restore (the member "verdict"); absent otherwise.
	Verdict string `json:"verdict,omitempty"`
	// NextSteps are the codes of what a person does after an adoption that completed, in the order that the text gives them (the member
	// "next_steps"); absent for every other result.
	NextSteps []string `json:"next_steps,omitempty"`
	// Findings are the findings of status, highest level first (the member "findings"); it is there for status, as [] when there is
	// none, and absent otherwise.
	Findings *[]FindingRef `json:"findings,omitempty"`
	// Owners, Cards and Files are of ritueel alone, keys, cards and files (the members "owners", "cards" and "files"): the
	// owners with their folders, all cards, and where ritueel keeps its files. Each is absent when it was not asked for.
	Owners *[]OwnerRef `json:"owners,omitempty"`
	Cards  *[]CardRef  `json:"cards,omitempty"`
	Files  *FilesRef   `json:"files,omitempty"`
	// Closes is the ceremony that close settled and the digest of its attempt (the member "closes"); absent otherwise.
	Closes *ClosesRef `json:"closes,omitempty"`
	// Report is the path in the bundle of the report that check restore wrote, drills/<time>-restore.json (the member "report");
	// absent when no report was written.
	Report string `json:"report,omitempty"`
	// Advice is the advice that check restore gives with a copy that did not pass (the member "advice"); absent otherwise.
	Advice string `json:"advice,omitempty"`
	// Fingerprint is the fingerprint of the adopted key that check restore checked a copy of, or of the signing key of sign
	// release (the member "fingerprint"); absent otherwise, and for a check that did not get as far as the key.
	Fingerprint string `json:"fingerprint,omitempty"`
	// LastRecord is the digest of the newest ceremony record of the bundle that check restore read (the member
	// "last_record_sha256"); absent otherwise.
	LastRecord string `json:"last_record_sha256,omitempty"`
	// Version is the release version (version only).
	Version string `json:"version,omitempty"`
	// Commit is the commit of the build (version only).
	Commit string `json:"commit,omitempty"`

	// Text is what the command prints on standard output with --output text. It is not
	// part of the JSON object.
	Text string `json:"-"`
	// The members of publish (docs/reference/cli.md, "publish"); each is absent for every other command. None holds a user
	// ID, a mail address, a user name or the words of a server.
	//
	// Servers are the key servers that were asked, and what each has of each key.
	Servers []ServerRef `json:"servers,omitempty"`
	// GitHub is what the public list of the user name that was given has.
	GitHub *GitHubRef `json:"github,omitempty"`
	// FoundKeys are the day-to-day keys in the copies that publish --older found.
	FoundKeys []FoundKeyRef `json:"found_keys,omitempty"`
	// EndPlan is the one plan from what the person said about these keys. Nothing of it is done: it is not built.
	EndPlan *EndPlanRef `json:"end_plan,omitempty"`
	// Keyservers is the list of key servers of this computer.
	Keyservers *KeyserversRef `json:"keyservers,omitempty"`
	// Saved is the file that publish --save wrote.
	Saved *CheckedFile `json:"saved,omitempty"`
	// Message is the line for a person of a refused Result (the exit code 3 or 4): Run writes it on
	// standard error as "ritueel: MESSAGE", after the warning lines, in both output modes. It is not
	// part of the JSON object. With an empty Message Run writes "refused: " and the reason codes, as it
	// does for a Refusal. A Result that did not refuse leaves it empty.
	Message string `json:"-"`
}

// PlanRef is the member "plan" of the JSON object: where the plan file is, relative to the bundle, its
// SHA-256 and the first eight characters of it.
type PlanRef struct {
	// Path is the path of plan.json in the bundle, history/CEREMONY/plan.json.
	Path string `json:"path"`
	// SHA256 is the plan digest, 64 lower-case hexadecimal digits.
	SHA256 string `json:"sha256"`
	// Prefix is the first eight characters of the digest, which a person types to confirm.
	Prefix string `json:"prefix"`
}

// RecordRef is the member "record" of the JSON object: where the ceremony record is, relative to the
// bundle, and its SHA-256.
type RecordRef struct {
	// Path is the path of record.json in the bundle, history/CEREMONY/record.json.
	Path string `json:"path"`
	// SHA256 is the digest of the file, 64 lower-case hexadecimal digits.
	SHA256 string `json:"sha256"`
}

// ArtifactRef is one entry of Result.Artifacts: a file that the ceremony record lists, with the digest of
// the bytes that were read back from the disk.
type ArtifactRef struct {
	// Path is the path of the file in the bundle; for sign release, the path as it was given.
	Path string `json:"path"`
	// SHA256 is the digest of the file, 64 lower-case hexadecimal digits.
	SHA256 string `json:"sha256"`
}

// RootRef is one entry of Result.Roots (the member "roots" of docs/reference/cli.md). The member
// "x509_spki_sha256" is for an X.509 root key and is left out for an adopted OpenPGP key, whose member
// "openpgp_fingerprint" is left out for an X.509 root key.
type RootRef struct {
	// Label is the label of the key.
	Label string `json:"label"`
	// Store is the key store of the key: "software".
	Store string `json:"store"`
	// Test is true for a test root.
	Test bool `json:"test"`
	// X509SPKISHA256 is the pin of the key: the SHA-256 of its DER SubjectPublicKeyInfo.
	X509SPKISHA256 string `json:"x509_spki_sha256,omitempty"`
	// OpenPGPFingerprint is the fingerprint of an adopted OpenPGP key.
	OpenPGPFingerprint string `json:"openpgp_fingerprint,omitempty"`
	// NotAfter is when the root certificate of the key ends, or the key of an adoption.
	NotAfter string `json:"not_after"`
	// Role, Active, Revoked and Card are of a bundle with several main keys, in status only: the role of the key, whether
	// it is the active one, why it is revoked, and the root card and row of a born key.
	Role    string   `json:"role,omitempty"`
	Active  bool     `json:"active,omitempty"`
	Revoked string   `json:"revoked,omitempty"`
	Card    *CardRow `json:"card,omitempty"`
}

// CardRow is a root card and the row of its slot map that holds a key.
type CardRow struct {
	Serial string `json:"serial"`
	Row    int64  `json:"row"`
}

// DueRef is the member "due_under_published" of status: what stands under an earlier main key and not yet under the
// published one.
type DueRef struct {
	Label        string   `json:"label"`
	Capabilities []string `json:"capabilities"`
	Encryption   bool     `json:"encryption"`
	// Standby says that a new standby is due. It is absent otherwise.
	Standby bool `json:"standby,omitempty"`
}

// RetirementRef is the member "retirement" of status: the retirement rule of the adopted key.
type RetirementRef struct {
	Label       string   `json:"label"`
	OverlapEnds string   `json:"overlap_ends"`
	OverlapOver bool     `json:"overlap_over"`
	Missing     []string `json:"missing"`
}

// CheckState is one entry of Result.Checks: the number of a check and its result.
type CheckState struct {
	// N is the number of the check, 1 to 9.
	N int `json:"n"`
	// Result is "passed", "failed" or "not-run".
	Result string `json:"result"`
}

// CheckedFile is one entry of Result.Checked: a file that was read and checked, and the digest
// of the bytes that were read.
type CheckedFile struct {
	// Name is the base name of the file as the command was given it. A name that is not plain
	// never gets here: the reader of files refuses it before the file is read.
	Name string `json:"name"`
	// SHA256 is the SHA-256 of the bytes that were read and checked, in lower-case hexadecimal;
	// the file is not read a second time for it.
	SHA256 string `json:"sha256"`
}

// writeJSON writes the object and a newline, and nothing else.
func writeJSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}
