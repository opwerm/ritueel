package files

import (
	"slices"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/strictjson"
)

// Attempt is attempt.json, version 1: the members of the table "The attempt" of
// docs/reference/ceremony-record.md. [ReadAttempt] requires version, ceremony and plan_sha256, the
// members that a check of the history reads; root and started_at are optional, checked when
// present, and refused as an empty text.
type Attempt struct {
	Version    int64  `json:"version"`
	Ceremony   string `json:"ceremony"`
	PlanSHA256 string `json:"plan_sha256"`
	Root       string `json:"root,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
}

// ReadAttempt reads the bytes of one attempt.json, as [ReadRecord] reads a record: the version
// first and alone, then the strict reader, then the rules of the page.
func ReadAttempt(data []byte) (*Attempt, error) {
	var a Attempt
	if err := readVersioned(data, "attempt", &a, "root", "started_at"); err != nil {
		return nil, err
	}
	c := checker{what: "attempt"}
	for _, err := range []error{
		c.name("ceremony", a.Ceremony, true),
		c.digest("plan_sha256", a.PlanSHA256, true),
		c.time("started_at", a.StartedAt, false),
	} {
		if err != nil {
			return nil, err
		}
	}
	return &a, nil
}

// Canonical returns the attempt in the canonical form of RFC 8785, with no trailing newline.
func (a *Attempt) Canonical() ([]byte, error) { return canonjson.Marshal(a) }

// Plan is plan.json, version 1 or 2 ([Plan.LowestVersion]): the members of the table "The plan" of
// docs/reference/ceremony-record.md. [ReadPlan] requires version, ceremony, command (apply) and
// trust_sequence, the members that a check of the history reads, and checks the digests, times and paths it
// finds. The plan of a set-up of a card has card_setup instead of trust_sequence: see [CardSetup]. The plan of a
// load of an encryption key has card_load instead of it: see [CardLoad]. The plan of a make of that key has
// encryption_key beside it: see [EncryptionKey].
// The members whose shape the page leaves open or Proposed are read as any, a list of any, or
// strictjson.Raw, and are not looked into.
type Plan struct {
	Version          int64          `json:"version"`
	Ceremony         string         `json:"ceremony"`
	Command          string         `json:"command"`
	Arguments        strictjson.Raw `json:"arguments,omitempty"`
	MadeAt           string         `json:"made_at,omitempty"`
	Ritueel          strictjson.Raw `json:"ritueel,omitempty"`
	CeremonyTime     string         `json:"ceremony_time,omitempty"`
	Wanted           []FileRef      `json:"wanted,omitempty"`
	Inputs           []FileRef      `json:"inputs,omitempty"`
	Applies          []any          `json:"applies,omitempty"`
	LeavesOut        []any          `json:"leaves_out,omitempty"`
	LastRecordSHA256 string         `json:"last_record_sha256,omitempty"`
	Root             *PlanRoot      `json:"root,omitempty"`
	RootReason       string         `json:"root_reason,omitempty"`
	// Adoption is the member of the plan of an adoption (the change adopt), read as it is and not looked into
	// here: the engine's reader of a plan holds it to its shape.
	Adoption strictjson.Raw `json:"adoption,omitempty"`
	// Bindings is the member of the plan of a ceremony that binds subkeys under an adopted key (the change bind-subkey), read
	// as Adoption is. Each operation on a key has a member of its own, and a plan holds one of them.
	Bindings     strictjson.Raw `json:"bindings,omitempty"`
	Requests     []any          `json:"requests,omitempty"`
	Signatures   []any          `json:"signatures,omitempty"`
	Births       []any          `json:"births,omitempty"`
	Touches      int64          `json:"touches,omitempty"`
	BaseSequence int64          `json:"base_sequence,omitempty"`
	// CloudSigningKey is only beside Bindings, when the subkey that is bound is a signing key in the cloud key service.
	CloudSigningKey *CloudSigningPlan `json:"cloud_signing_key,omitempty"`
	// CardSetup is only in the plan of a set-up of a card.
	CardSetup *CardSetup `json:"card_setup,omitempty"`
	// EncryptionKey is only in the plan of a make of an encryption key, and CardLoad only in the plan of a load.
	EncryptionKey *EncryptionKey `json:"encryption_key,omitempty"`
	CardLoad      *CardLoad      `json:"card_load,omitempty"`
	// CardAdoption is only in the plan of the adoption of a root card.
	CardAdoption *CardAdoptionPlan `json:"card_adoption,omitempty"`
	// CardSecretsAnswer is only in the plan of an answer to a request for card secrets.
	CardSecretsAnswer *CardSecretsAnswerPlan `json:"card_secrets_answer,omitempty"`
	// MainKeyBirth is only in the plan of the birth of main keys on root cards.
	MainKeyBirth *MainKeyBirthPlan `json:"main_key_birth,omitempty"`
	// CompanyBirth is only in the plan of the birth of a company's root on two root cards.
	CompanyBirth *CompanyBirthPlan `json:"company_birth,omitempty"`
	// CloudBirth is only in the plan of the birth of a company's root in the cloud key service.
	CloudBirth *CloudBirthPlan `json:"cloud_birth,omitempty"`
	// CardRevocation is only in the plan of the revocation of the subkeys of a lost card.
	CardRevocation *CardRevocationPlan `json:"card_revocation,omitempty"`
	// SubkeyChanges is only in the plan that adds and ends day-to-day keys which the person named.
	SubkeyChanges *SubkeyChangesPlan `json:"subkey_changes,omitempty"`
	// Renewal is in the plan of a renewal, and of a ceremony that signs an intermediate: see [RenewalPlan].
	Renewal *RenewalPlan `json:"renewal,omitempty"`
	// Intermediate is only in the plan of a ceremony that signs an intermediate.
	Intermediate *IntermediatePlan `json:"intermediate,omitempty"`
	// CompanyAdd is only in the plan of an added root key: see [CompanyAddPlan].
	CompanyAdd *CompanyAddPlan `json:"company_add,omitempty"`
	// CompanyRetire is only in the plan of a root key that ends: see [CompanyRetirePlan].
	CompanyRetire *CompanyRetirePlan `json:"company_retire,omitempty"`
	// WithoutRequests is only in the plan of a renewal of a company's root: see [memberWithoutRequests].
	WithoutRequests []string `json:"without_requests,omitempty"`
	// TrustSequence is a pointer so that a missing member is told from a zero. It is nil only in the
	// plan of a set-up, in the plan of a load, in the plan of the adoption of a root card and in the plan of an answer.
	TrustSequence *int64 `json:"trust_sequence,omitempty"`
}

// ReadPlan reads the bytes of one plan.json, as [ReadRecord] reads a record.
func ReadPlan(data []byte) (*Plan, error) {
	var p Plan
	if err := readUpTo(ExtendedVersion, data, "plan", &p, "made_at", "ceremony_time", "last_record_sha256", "root_reason",
		memberCompanyAdd+".replaces", memberCompanyAdd+".overlap_until", memberCompanyRetire+".crl_ends", memberCompanyRetire+".replaced_by",
		memberCompanyRetire+".overlap_until", memberCompanyRetire+".retire_on", memberCompanyRetire+".retire_reason"); err != nil {
		return nil, err
	}
	c := checker{what: "plan"}
	if err := c.withoutRequests(data, p.WithoutRequests, p.Applies); err != nil {
		return nil, err
	}
	if err := c.planVersion(data, &p); err != nil {
		return nil, err
	}
	for _, err := range []error{
		c.name("ceremony", p.Ceremony, true),
		c.oneOf("command", p.Command, CommandApply),
		c.time("made_at", p.MadeAt, false),
		c.time("ceremony_time", p.CeremonyTime, false),
		c.refs("wanted", p.Wanted),
		c.refs("inputs", p.Inputs),
		c.digest("last_record_sha256", p.LastRecordSHA256, false),
	} {
		if err != nil {
			return nil, err
		}
	}
	var shape func([]byte, *Plan) error
	switch {
	// The birth of a cloud root refuses the member of every other kind, the renewal's too, and so do an added root key and the
	// end of one.
	case p.CloudBirth != nil || holdsChange(p.Applies, ChangeMakeCloudKey):
		shape = c.cloudPlan
	case p.CompanyAdd != nil || holdsChange(p.Applies, ChangeAddCompanyKey):
		shape = c.companyAddPlan
	case p.CompanyRetire != nil || holdsChange(p.Applies, ChangeRetireCompanyKey):
		shape = c.companyRetirePlan
	// An intermediate comes before the renewal of the key that signs it, and holds that renewal to its rules.
	case p.Intermediate != nil || holdsChange(p.Applies, ChangeSignIntermediate):
		shape = c.intermediatePlan
	// A renewal comes before all the others, so that no other kind reads a plan that holds one: its rules refuse the member of every other kind.
	case p.Renewal != nil || holdsChange(p.Applies, ChangeRenew):
		shape = func(data []byte, p *Plan) error { return c.renewalPlan(data, p, p.Applies) }
	// The revocation of a card comes next, and refuses the member of every other kind too.
	case p.CardRevocation != nil:
		shape = c.cardRevocationPlan
	case p.SubkeyChanges != nil || holdsChange(p.Applies, ChangeAddSubkey):
		shape = c.subkeyChangesPlan
	// The answer comes first: its rules refuse the member of every other kind.
	case p.CardSecretsAnswer != nil || holdsChange(p.Applies, ChangeAnswerCardSecrets):
		shape = c.cardSecretsAnswerPlan
	case p.CompanyBirth != nil || holdsChange(p.Applies, ChangeMakeCompanyKey):
		shape = c.companyPlan
	case p.MainKeyBirth != nil || holdsChange(p.Applies, ChangeMakeMainKey):
		shape = c.mainKeyPlan
	case p.CardAdoption != nil || holdsChange(p.Applies, ChangeAdoptCard):
		shape = c.cardAdoptionPlan
	case p.CardSetup != nil || holdsSetup(p.Applies):
		shape = c.setupPlan
	case p.EncryptionKey != nil || holdsChange(p.Applies, ChangeMakeEncryptionKey):
		shape = c.makePlan
	case p.CardLoad != nil || holdsChange(p.Applies, ChangeLoadEncryptionKey):
		shape = c.loadPlan
	}
	if shape != nil {
		if err := shape(data, &p); err != nil {
			return nil, err
		}
	} else if p.TrustSequence == nil {
		return nil, c.missing("trust_sequence")
	}
	if err := c.oneKind(&p); err != nil {
		return nil, err
	}
	if err := c.cloudSigningPlan(&p); err != nil {
		return nil, err
	}
	if err := c.signers(p.Root, p.Signatures); err != nil {
		return nil, err
	}
	if err := c.planForm(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// oneKind refuses a plan with the members of two kinds. The rules of most kinds name what is wrong before; this holds every
// kind to it, a new one too: its member goes into the list here. An intermediate stands beside the renewal of the key that
// signs it, and no other two stand together.
func (c checker) oneKind(p *Plan) error {
	var has []string
	for _, m := range []struct {
		name  string
		there bool
	}{
		{"adoption", len(p.Adoption) != 0}, {"bindings", len(p.Bindings) != 0}, {"card_setup", p.CardSetup != nil},
		{"encryption_key", p.EncryptionKey != nil}, {"card_load", p.CardLoad != nil}, {"card_adoption", p.CardAdoption != nil},
		{"card_secrets_answer", p.CardSecretsAnswer != nil}, {"main_key_birth", p.MainKeyBirth != nil}, {"company_birth", p.CompanyBirth != nil},
		{"cloud_birth", p.CloudBirth != nil}, {"card_revocation", p.CardRevocation != nil}, {"renewal", p.Renewal != nil},
		{memberIntermediate, p.Intermediate != nil}, {"subkey_changes", p.SubkeyChanges != nil},
		{memberCompanyAdd, p.CompanyAdd != nil}, {memberCompanyRetire, p.CompanyRetire != nil},
	} {
		if m.there {
			has = append(has, m.name)
		}
	}
	if len(has) < 2 || slices.Equal(has, []string{"renewal", memberIntermediate}) {
		return nil
	}
	return formatError(c.what, has[1], "stands beside %s, and a plan is of one kind", has[0])
}

// Canonical returns the plan in the canonical form of RFC 8785, with no trailing newline. A plan
// that is not of a set-up is read with a trust_sequence, so such a plan to write has one.
func (p *Plan) Canonical() ([]byte, error) { return canonjson.Marshal(p) }
