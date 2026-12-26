package files

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// The answer to the request of a second bundle for the secrets of a root card: the one change of an apply that opens this bundle's sealed file of
// the card and seals the secrets again for the card file and the generation of the request (record 0003, rules 9 and 27). It uses no card, signs
// nothing and writes no trust set. Its record lists no artifact, so the answer may be deleted later. All of it is read only with
// [wanted.CardBornKeys].

const (
	// ChangeAnswerCardSecrets is the change of the answer. Its object is cards/<name>, the card file of the answering bundle, and it is the only
	// change of its plan and record.
	ChangeAnswerCardSecrets = "answer-card-secrets"
	// NeedSourcePassphrase is the passphrase of the sealed file that is opened.
	NeedSourcePassphrase = "source-passphrase"
	// NeedHandOverPassphrase is the new passphrase of the answer, typed twice.
	NeedHandOverPassphrase = "hand-over-passphrase"
)

// CardSecretsAnswerPlan is the member card_secrets_answer of a plan. It holds no secret.
type CardSecretsAnswerPlan struct {
	// Card is the name of this bundle's card file, without ".yaml", and Serial the serial of the card.
	Card   string `json:"card"`
	Serial string `json:"serial"`
	// ForCard is the name of the requester's card file and Generation the generation that the answer is sealed for.
	ForCard    string `json:"for_card"`
	Generation int64  `json:"generation"`
	// Source is this bundle's sealed file of the card, and Request the file of the request.
	Source  FileRef `json:"source"`
	Request FileRef `json:"request"`
	// Writes is where the answer is written: beside the request.
	Writes string `json:"writes"`
	// Needs are the secrets that the run asks a person for.
	Needs []string `json:"needs"`
}

// CardSecretsAnswer is the member card_secrets_answer of the record of a completed answer.
type CardSecretsAnswer struct {
	Card   string `json:"card"`
	Serial string `json:"serial"`
	// RequestSHA256 and AnswerSHA256 are the digests of the request and of the answer.
	RequestSHA256 string `json:"request_sha256"`
	AnswerSHA256  string `json:"answer_sha256"`
}

// NeedsOfCardSecretsAnswer is what the run of an answer needs: no card, no PIN and no touch.
func NeedsOfCardSecretsAnswer() []string {
	return []string{NeedSourcePassphrase, NeedHandOverPassphrase}
}

// refuseCardSecretsAnswerOff refuses a member card_secrets_answer while the switch is off, with the words of a member that no version knows.
func refuseCardSecretsAnswerOff(present bool) error {
	if !present || wanted.CardBornKeys() {
		return nil
	}
	return strictjson.Unmarshal([]byte(`{"card_secrets_answer":{}}`), &struct{}{}, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes})
}

// cardSecretsAnswerObject reads the one change of an answer and returns the name of its card.
func cardSecretsAnswerObject(changes []any) (name string, ok bool) {
	object, ok := oneChange(changes, ChangeAnswerCardSecrets)
	if !ok {
		return "", false
	}
	name, ok = strings.CutPrefix(object, CardObjectPrefix)
	return name, ok && wanted.ValidName(name) == nil
}

// answerSerial checks a serial as a request holds it.
func (c checker) answerSerial(serial string) error {
	if serial == "" || serial == "0" || wanted.SerialKey(serial) != serial {
		return formatError(c.what, "card_secrets_answer.serial", "is not a serial of 1 to %d digits without leading zeros, other than 0", wanted.MaxSerialDigits)
	}
	return nil
}

// cardSecretsAnswerRecord checks a record that holds an answer: in applied, in card_secrets_answer, or in both.
func (c checker) cardSecretsAnswerRecord(data []byte, r *Record) error {
	a := r.CardSecretsAnswer
	switch {
	case r.Command != CommandApply || r.Outcome != OutcomeCompleted:
		return formatError(c.what, "card_secrets_answer", "is only in a record of an apply that was completed")
	case a == nil:
		return c.missing("card_secrets_answer")
	}
	if name, ok := cardSecretsAnswerObject(r.Applied); !ok || name != a.Card {
		return formatError(c.what, "applied", "the answer to a request for card secrets is the one change of its record, and its object is cards/<name> of card_secrets_answer")
	}
	if len(r.Artifacts) != 0 {
		return formatError(c.what, "artifacts", "is an empty list in the record of an answer to a request for card secrets")
	}
	if err := c.refuseMembers(data, "is absent in the record of an answer to a request for card secrets",
		"root", "root_reason", "trust_sequence", "births_sha256", "signatures_sha256", "signatures", "requests", "revocations", "card_adoption", "overlap_until"); err != nil {
		return err
	}
	if err := c.answerSerial(a.Serial); err != nil {
		return err
	}
	if err := c.digest("card_secrets_answer.request_sha256", a.RequestSHA256, true); err != nil {
		return err
	}
	return c.digest("card_secrets_answer.answer_sha256", a.AnswerSHA256, true)
}

// cardSecretsAnswerPlan checks the plan of an answer.
func (c checker) cardSecretsAnswerPlan(data []byte, p *Plan) error {
	a := p.CardSecretsAnswer
	if a == nil {
		return c.missing("card_secrets_answer")
	}
	if name, ok := cardSecretsAnswerObject(p.Applies); !ok || name != a.Card {
		return formatError(c.what, "applies", "a plan with card_secrets_answer applies the one change %s of the card it names, and no other", ChangeAnswerCardSecrets)
	}
	if err := c.refuseMembers(data, "is absent in the plan of an answer to a request for card secrets",
		"trust_sequence", "base_sequence", "root", "root_reason", "signatures", "births", "touches", "requests", "adoption", "bindings",
		"card_setup", "encryption_key", "card_load", "card_adoption", "main_key_birth", "company_birth"); err != nil {
		return err
	}
	if err := c.answerSerial(a.Serial); err != nil {
		return err
	}
	switch {
	case wanted.ValidName(a.ForCard) != nil:
		return formatError(c.what, "card_secrets_answer.for_card", "is not the name of a card file")
	case a.Generation < 1 || a.Generation > MaxGeneration:
		return formatError(c.what, "card_secrets_answer.generation", "is not a whole number from 1 to %d", MaxGeneration)
	case !slices.Equal(a.Needs, NeedsOfCardSecretsAnswer()):
		return formatError(c.what, "card_secrets_answer.needs", "is not what an answer needs")
	}
	if err := c.digest("card_secrets_answer.source.sha256", a.Source.SHA256, true); err != nil {
		return err
	}
	if !SealedCardFits(a.Source, a.Card) {
		return formatError(c.what, "card_secrets_answer.source.path", "is not the sealed file of the card with that digest")
	}
	if err := c.digest("card_secrets_answer.request.sha256", a.Request.SHA256, true); err != nil {
		return err
	}
	// requests/<name>/<name>.card-secrets.json: the name is taken from the path, and the path is made of it again.
	name, _, _ := strings.Cut(strings.TrimPrefix(a.Request.Path, "requests/"), "/")
	request, answer, err := CardSecretsRequestPaths(name)
	if err != nil || a.Request.Path != request {
		return formatError(c.what, "card_secrets_answer.request.path", "is not the file of a request for card secrets")
	}
	if a.Writes != answer {
		return formatError(c.what, "card_secrets_answer.writes", "is not the answer beside the request")
	}
	return nil
}
