package files

import (
	"slices"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/strictjson"
)

// Two of the commands that leave a ceremony record ([CommandRevoke] is the third), and the three outcomes of a record.
const (
	// CommandApply is a ceremony of a plan.
	CommandApply = "apply"
	// CommandClose is the closing record of a ceremony that stopped.
	CommandClose = "close"
	// OutcomeCompleted is a ceremony that signed what its plan said.
	OutcomeCompleted = "completed"
	// OutcomeDeclined is a ceremony in which the person declined the request.
	OutcomeDeclined = "declined"
	// OutcomeClosed is the outcome of a closing record.
	OutcomeClosed = "closed"
)

// FileRef is a file that a record or a plan lists: a path and the SHA-256 of the file's bytes as
// stored.
type FileRef struct {
	// Path is the path of the file: in a bundle for an artifact, and under wanted/ of the
	// ceremony folder for a copy of a wanted file.
	Path string `json:"path"`
	// SHA256 is the digest of the file.
	SHA256 string `json:"sha256"`
}

// PlanRoot is the root key that signs: "root" in the plan and in the record.
type PlanRoot struct {
	// Label is the key's label.
	Label string `json:"label,omitempty"`
	// Store is the key store.
	Store string `json:"store,omitempty"`
	// X509 is the fingerprint of the X.509 key.
	X509 string `json:"x509,omitempty"`
	// OpenPGP is the fingerprint of the OpenPGP primary.
	OpenPGP string `json:"openpgp,omitempty"`
	// Test is true for a test root.
	Test bool `json:"test,omitempty"`
	// Copyable is true for a key file.
	Copyable bool `json:"copyable,omitempty"`
}

// Confirmation is "confirmation" of a record: how the plan was confirmed, and when.
type Confirmation struct {
	// By is [ConfirmedTyped] or one of the four words after it. It takes part in the version of the record:
	// [Record.LowestVersion].
	By string `json:"by"`
	// At is when, a time; it is left out when not known.
	At string `json:"at,omitempty"`
}

// Advisory is "advisory_review" of a record.
type Advisory struct {
	// At is when the holder answered; it is left out when not known.
	At string `json:"at,omitempty"`
	// Note is the short note of what they read.
	Note string `json:"note"`
}

// Declined is "declined" of a declining record.
type Declined struct {
	// Stem is the request declined.
	Stem string `json:"stem"`
	// Reason is the reason the person gave.
	Reason string `json:"reason"`
}

// Closes is "closes" of a closing record: the attempt it resolves.
type Closes struct {
	// Ceremony is the name of the ceremony whose attempt is closed.
	Ceremony string `json:"ceremony"`
	// AttemptSHA256 is the digest of that attempt file.
	AttemptSHA256 string `json:"attempt_sha256"`
	// Reason is the reason the person gave.
	Reason string `json:"reason"`
	// BirthsSHA256 and SignaturesSHA256 are the digests of the two journals of that attempt as they stood at the close,
	// over all their bytes, or [JournalAbsent]. A record that was written before the members holds neither.
	BirthsSHA256     string `json:"births_sha256,omitempty"`
	SignaturesSHA256 string `json:"signatures_sha256,omitempty"`
}

// JournalAbsent is the value of a journal member of "closes" for a journal that was not there at the close.
const JournalAbsent = "absent"

// Record is record.json, version 1 or 2: the members of the table "The record" of
// docs/reference/ceremony-record.md. Version 2 must have a confirmation. It is one of the window, or the record holds a
// member that version 1 does not know: [Record.LowestVersion]. A member whose shape the page leaves open or Proposed is
// kept as any, a list of any or strictjson.Raw, and is not looked into. The lists revocations and requests
// are typed: [RevocationEntry] and [RecordRequest].
//
// What [ReadRecord] requires: version, ceremony, command, outcome, transcript_sha256 and artifacts
// (the member present, the list may be empty) in every record; plan_sha256 and a wanted list
// with at least one entry (a plan always uses ritueel.yaml) in a record of the command apply;
// closes with its ceremony and attempt_sha256 in a record of the command close. The members
// attempt_sha256, births_sha256 and signatures_sha256 are optional, and are only in a completed
// apply. A time inside
// confirmation and advisory_review is checked when it is there, and is not required. It refuses what
// the table says is absent or only in some records: closes only in a closing record, declined
// only when the outcome is declined, no plan_sha256, root or root_reason in a closing record,
// and the command close with the outcome closed and no other. The list revocations is only in a
// completed apply, is not empty, and each entry is whole (see [RevocationEntry]). The list requests
// is only in a completed apply, is not empty, has no stem twice, and each entry is whole (see
// [RecordRequest]). That the list fits the changes of the record is [CheckRequestsFit].
type Record struct {
	Version          int64          `json:"version"`
	Ceremony         string         `json:"ceremony"`
	Command          string         `json:"command"`
	Arguments        strictjson.Raw `json:"arguments,omitempty"`
	Outcome          string         `json:"outcome"`
	PlanSHA256       string         `json:"plan_sha256,omitempty"`
	PrevRecordSHA256 string         `json:"prev_record_sha256,omitempty"`
	StartedAt        string         `json:"started_at,omitempty"`
	FinishedAt       string         `json:"finished_at,omitempty"`
	Root             *PlanRoot      `json:"root,omitempty"`
	RootReason       string         `json:"root_reason,omitempty"`
	SlotMapVersion   int64          `json:"slot_map_version,omitempty"`
	Confirmation     *Confirmation  `json:"confirmation,omitempty"`
	RanOn            string         `json:"ran_on,omitempty"`
	LimitShown       bool           `json:"limit_shown,omitempty"`
	// Requests is one entry for each request that the ceremony bound, in the order of the changes. It
	// is only in a completed apply. A record of a ceremony that was written before the member holds
	// none.
	Requests   []RecordRequest `json:"requests,omitempty"`
	Wanted     []FileRef       `json:"wanted,omitempty"`
	Applied    []any           `json:"applied,omitempty"`
	LeftOut    []any           `json:"left_out,omitempty"`
	Signatures []any           `json:"signatures,omitempty"`
	Artifacts  []FileRef       `json:"artifacts"`
	// The digests of the attempt and of the two journals of the ceremony. They are optional: a
	// record names the file when the ceremony wrote it. The three names are written here and in
	// recordNoEmpty and in validate, and nowhere else.
	AttemptSHA256    string    `json:"attempt_sha256,omitempty"`
	BirthsSHA256     string    `json:"births_sha256,omitempty"`
	SignaturesSHA256 string    `json:"signatures_sha256,omitempty"`
	TrustSequence    int64     `json:"trust_sequence,omitempty"`
	TranscriptSHA256 string    `json:"transcript_sha256"`
	AdvisoryReview   *Advisory `json:"advisory_review,omitempty"`
	Declined         *Declined `json:"declined,omitempty"`
	Closes           *Closes   `json:"closes,omitempty"`
	// Revocations lists the digest of each revocation signature and of each removal authorisation
	// that the ceremony made. It is only in a completed apply; it holds at most [MaxRevocations]
	// entries and no pair of label and reason twice.
	Revocations []RevocationEntry `json:"revocations,omitempty"`
	// CardAdoption is only in the record of a completed adoption of a root card.
	CardAdoption *CardAdoption `json:"card_adoption,omitempty"`
	// CardSecretsAnswer is only in the record of a completed answer to a request for card secrets.
	CardSecretsAnswer *CardSecretsAnswer `json:"card_secrets_answer,omitempty"`
	// OverlapUntil is only in the record of a birth of main keys, or of an added root key: the day the overlap of the two
	// keys ends, as the plan holds it.
	OverlapUntil string `json:"overlap_until,omitempty"`
	// NoEarlierKey is true only in the record of the birth of the first two main keys of a person who had no key before (record 0027).
	// It is a member of version 2.
	NoEarlierKey bool `json:"no_earlier_key,omitempty"`
	// ForSoftware is true only in the record of the birth of the two main keys of a key for software, beside NoEarlierKey.
	// It is a member of version 2.
	ForSoftware bool `json:"for_software,omitempty"`
	// Revokes is only in the record of the command revoke.
	Revokes *RevokedKey `json:"revokes,omitempty"`
	// CertificateOnly is only in the record of the birth of a certificate root, which has no GPG release key, of a key that
	// is added to one, and of a revoked key of one. It is a member of version 2.
	CertificateOnly bool `json:"certificate_only,omitempty"`
	// CloudRoot is only in the record of a ceremony that signed with a company's root in the cloud key service. It is a
	// member of version 2.
	CloudRoot *CloudRoot `json:"cloud_root,omitempty"`
	// CloudSigningKey is only in the record of a ceremony that bound a signing key in the cloud key service. It is a member
	// of version 2.
	CloudSigningKey *CloudSigningKey `json:"cloud_signing_key,omitempty"`
	// WithoutRequests is only in the record of a renewal of a company's root: see [memberWithoutRequests]. It is a member of
	// version 2.
	WithoutRequests []string `json:"without_requests,omitempty"`
}

// The words of the member change of an applied entry that a reader of the history knows.
const (
	// ChangeAdopt is the change of the adoption of an OpenPGP key.
	ChangeAdopt = "adopt"
	// ChangeIdentity is the change of the user IDs of an adopted key. A later version of ritueel makes it; the word is known now, so that a
	// bundle that holds such a record is told from one that holds a ceremony of another kind.
	ChangeIdentity = "identity"
	// ChangeBindSubkey is the change that binds a subkey, whose request came from outside, under the adopted key. Its object is the delegation. A
	// ceremony may bind more than one, and then its record holds one entry for each.
	ChangeBindSubkey = "bind-subkey"
	// ChangeRevokeSubkey is the change that revokes a subkey of the published or the adopted key. A later version of ritueel makes it; the
	// word is known now, so that the state of a bundle that holds such a record is read. A ceremony may revoke more than one, and then its
	// record holds one entry for each.
	ChangeRevokeSubkey = "revoke-subkey"
	// ChangeAddSubkey is the change that puts a subkey into the certificate of its main key, which bound it before: a
	// copy elsewhere had it. It is a word of version 2.
	ChangeAddSubkey = "add-subkey"
)

// AppliedChange is one entry of "applied" of a record: the word of the change and the object it applied to. Both are bytes of the bundle, shown
// only escaped.
type AppliedChange struct {
	Change string
	Object string
}

// Changes reads "applied" into its typed form, in the order of the record. An entry that is not an object with the two members change and
// object, each a text, and no other member, is an error, and no list is returned. A record with no applied has no change.
func (r *Record) Changes() ([]AppliedChange, error) {
	out := make([]AppliedChange, 0, len(r.Applied))
	for _, e := range r.Applied {
		m, ok := e.(map[string]any)
		if !ok || len(m) != 2 {
			return nil, formatError("ceremony record", "applied", "has an entry that is not an object with a change and an object")
		}
		change, ok1 := m["change"].(string)
		object, ok2 := m["object"].(string)
		if !ok1 || !ok2 {
			return nil, formatError("ceremony record", "applied", "has an entry whose change or object is not a text")
		}
		out = append(out, AppliedChange{Change: change, Object: object})
	}
	return out, nil
}

// recordNoEmpty are the optional members of a record that are a digest, a time, a name or a word,
// and that are left out rather than written as an empty text.
var recordNoEmpty = []string{
	"prev_record_sha256", "plan_sha256", "started_at", "finished_at", "root_reason", "ran_on",
	"confirmation.at", "advisory_review.at", "attempt_sha256", "births_sha256", "signatures_sha256", "overlap_until",
	"closes.births_sha256", "closes.signatures_sha256", "revokes.x509_spki_sha256", "revokes.removal_sha256",
}

// ReadRecord reads the bytes of one record.json. It reads the version first and alone: a version
// other than 1 and 2 is a *[VersionError] and nothing else of the file is read. Any other fault
// wraps strictjson.ErrMalformed or is a *[FormatError]. It does not test the canonical form: the
// caller does, on the same bytes, with canonjson.IsCanonical.
func ReadRecord(data []byte) (*Record, error) {
	var r Record
	if err := readUpTo(WindowRecordVersion, data, "ceremony record", &r, recordNoEmpty...); err != nil {
		return nil, err
	}
	c := checker{what: "ceremony record"}
	if err := c.requestForms(data); err != nil {
		return nil, err
	}
	if err := c.withoutRequests(data, r.WithoutRequests, r.Applied); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	signs := holdsChange(r.Applied, ChangeSignIntermediate)
	if !signs && slices.ContainsFunc(r.Requests, func(q RecordRequest) bool { return q.Type == RequestTypeX509Intermediate }) {
		return nil, formatError(c.what, "requests", "holds the request of an intermediate, and the record signed none")
	}
	if signs {
		if err := c.intermediateRecord(data, &r); err != nil {
			return nil, err
		}
	}
	if !signs && holdsChange(r.Applied, ChangeRenew) {
		if err := c.renewalRecord(data, &r, r.Applied); err != nil {
			return nil, err
		}
	} else if !signs && slices.ContainsFunc(r.Requests, func(q RecordRequest) bool { return q.Delegation != nil }) {
		return nil, formatError(c.what, "requests.delegation", "is only in the record of a renewal: the stem of a request that binds a subkey is the name of its delegation")
	}
	if r.CardSecretsAnswer != nil || holdsChange(r.Applied, ChangeAnswerCardSecrets) {
		if err := c.cardSecretsAnswerRecord(data, &r); err != nil {
			return nil, err
		}
	}
	if r.CardAdoption != nil || holdsChange(r.Applied, ChangeAdoptCard) {
		if err := c.cardAdoptionRecord(data, &r); err != nil {
			return nil, err
		}
	}
	if err := c.overlapRecord(&r); err != nil {
		return nil, err
	}
	if err := c.firstKeyRecord(data, &r); err != nil {
		return nil, err
	}
	if err := c.mainKeyRecord(data, &r); err != nil {
		return nil, err
	}
	if err := c.companyRecord(data, &r); err != nil {
		return nil, err
	}
	if err := c.cloudRecord(data, &r); err != nil {
		return nil, err
	}
	if err := c.cloudSigningRecord(&r); err != nil {
		return nil, err
	}
	if err := c.companyAddRecord(data, &r); err != nil {
		return nil, err
	}
	if err := c.companyRetireRecord(data, &r); err != nil {
		return nil, err
	}
	for _, kind := range []struct {
		word  string
		check func([]byte, *Record) error
	}{
		{ChangeSetCardSecret, c.setupRecord},
		{ChangeMakeEncryptionKey, c.makeRecord},
		{ChangeLoadEncryptionKey, c.loadRecord},
	} {
		if holdsChange(r.Applied, kind.word) {
			if err := kind.check(data, &r); err != nil {
				return nil, err
			}
		}
	}
	// A closing record has no signatures: validateKinds refuses them.
	if r.Command == CommandApply {
		if err := c.signers(r.Root, r.Signatures); err != nil {
			return nil, err
		}
	}
	return &r, nil
}

// Canonical returns the record in the canonical form of RFC 8785, with no trailing newline: the
// bytes that ritueel writes and that a digest is over. A nil list of artifacts is written as an
// empty list, because the member always appears.
func (r *Record) Canonical() ([]byte, error) {
	c := *r
	if c.Artifacts == nil {
		c.Artifacts = []FileRef{}
	}
	return canonjson.Marshal(&c)
}

func (r *Record) validate() error {
	c := checker{what: "ceremony record"}
	steps := []error{
		c.name("ceremony", r.Ceremony, true),
		c.oneOf("command", r.Command, commands()...),
		c.oneOf("outcome", r.Outcome, OutcomeCompleted, OutcomeDeclined, OutcomeClosed),
		c.digest("plan_sha256", r.PlanSHA256, false),
		c.digest("prev_record_sha256", r.PrevRecordSHA256, false),
		c.time("started_at", r.StartedAt, false),
		c.time("finished_at", r.FinishedAt, false),
		c.digest("transcript_sha256", r.TranscriptSHA256, true),
		c.digest("attempt_sha256", r.AttemptSHA256, false),
		c.digest("births_sha256", r.BirthsSHA256, false),
		c.digest("signatures_sha256", r.SignaturesSHA256, false),
	}
	for _, err := range steps {
		if err != nil {
			return err
		}
	}
	if r.Artifacts == nil {
		return c.missing("artifacts")
	}
	if err := c.refs("artifacts", r.Artifacts); err != nil {
		return err
	}
	if err := c.refs("wanted", r.Wanted); err != nil {
		return err
	}
	if err := r.validateConfirmation(c); err != nil {
		return err
	}
	if a := r.AdvisoryReview; a != nil {
		if err := c.time("advisory_review.at", a.At, false); err != nil {
			return err
		}
	}
	if err := c.revocations(r.Revocations); err != nil {
		return err
	}
	if err := c.requests(r.Requests); err != nil {
		return err
	}
	return r.validateKinds(c)
}

// validateConfirmation holds the confirmation to the version of the record, and refuses a button beside a signature: a click
// alone is never the yes to a plan that signs (record 0018, rule 7).
func (r *Record) validateConfirmation(c checker) error {
	cf, words := r.Confirmation, []string{ConfirmedTyped, ConfirmedFlag}
	if r.Version == WindowRecordVersion {
		if cf == nil {
			return c.missing("confirmation")
		}
		window := []string{ConfirmedName, ConfirmedEmail, ConfirmedButton}
		// a word of the command line stands in version 2 only beside a member of it, so that a ceremony has one form
		if r.holdsExtended() {
			window = append(window, words...)
		}
		words = window
	} else if r.holdsExtended() {
		return c.version(r.Version, ExtendedVersion)
	}
	if cf == nil {
		return nil
	}
	if err := c.oneOf("confirmation.by", cf.By, words...); err != nil {
		return err
	}
	if cf.By == ConfirmedButton && len(r.Signatures) > 0 {
		return formatError(c.what, "confirmation.by", "is button in a record with signatures: a plan that signs is confirmed with a typed name")
	}
	return c.time("confirmation.at", cf.At, false)
}

// validateKinds checks what the table says of each kind of record: the closing record, the
// record of a plan, and the declining record.
func (r *Record) validateKinds(c checker) error {
	if r.Declined != nil && r.Outcome != OutcomeDeclined {
		return formatError(c.what, "declined", "is only in a record with the outcome declined")
	}
	// A declined record and a closing record have no attempt and no journals of their own. For a
	// declined request no attempt is written and nothing is signed or born, and the journals are
	// made with the attempt; a closing record names the attempt it closes in closes and has no
	// journals. So the three members are only in a completed apply.
	if r.Outcome != OutcomeCompleted || r.Command != CommandApply {
		if r.Requests != nil {
			return formatError(c.what, "requests", "is only in a record of an apply that was completed: a declined record and a closing record bind nothing")
		}
		if r.Revocations != nil {
			return formatError(c.what, "revocations", "is only in a record of an apply that was completed: a declined record and a closing record make no revocation material")
		}
		for _, m := range []struct{ name, digest string }{
			{"attempt_sha256", r.AttemptSHA256}, {"births_sha256", r.BirthsSHA256}, {"signatures_sha256", r.SignaturesSHA256},
		} {
			if m.digest != "" {
				return formatError(c.what, m.name, "is only in a record of an apply that was completed: a declined record and a closing record have no attempt and no journals")
			}
		}
	}
	if r.Command == CommandRevoke {
		return c.revokeRecord(r)
	}
	if r.Revokes != nil {
		return formatError(c.what, "revokes", "is only in a record of revoke")
	}
	if r.Command == CommandApply {
		if r.Outcome == OutcomeClosed {
			return formatError(c.what, "outcome", "closed is the outcome of a closing record only")
		}
		if r.Closes != nil {
			return formatError(c.what, "closes", "is only in a closing record")
		}
		if r.PlanSHA256 == "" {
			return c.missing("plan_sha256")
		}
		if len(r.Wanted) == 0 {
			return c.missing("wanted")
		}
		return nil
	}
	// A closing record.
	switch {
	case r.Outcome != OutcomeClosed:
		return formatError(c.what, "outcome", "a closing record has the outcome closed")
	case r.PlanSHA256 != "":
		return formatError(c.what, "plan_sha256", "is absent in a closing record")
	case r.Root != nil:
		return formatError(c.what, "root", "is absent in a closing record")
	case r.RootReason != "":
		return formatError(c.what, "root_reason", "is absent in a closing record")
	case r.Signatures != nil:
		return formatError(c.what, "signatures", "is absent in a closing record: it signs nothing")
	case r.Closes == nil:
		return c.missing("closes")
	}
	if err := c.name("closes.ceremony", r.Closes.Ceremony, true); err != nil {
		return err
	}
	if err := c.digest("closes.attempt_sha256", r.Closes.AttemptSHA256, true); err != nil {
		return err
	}
	// Both journals are named, or neither: one alone would leave the other unheld in silence.
	births, signs := r.Closes.BirthsSHA256, r.Closes.SignaturesSHA256
	if (births == "") != (signs == "") {
		return formatError(c.what, "closes", "names one journal and not the other: births_sha256 and signatures_sha256 are both there or both absent")
	}
	for _, m := range []struct{ name, value string }{{"closes.births_sha256", births}, {"closes.signatures_sha256", signs}} {
		if m.value != "" && m.value != JournalAbsent && !IsDigest(m.value) {
			return formatError(c.what, m.name, "is not a SHA-256 digest and not the word absent")
		}
	}
	return nil
}
