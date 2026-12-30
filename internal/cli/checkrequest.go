package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/bundle"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/attest"
	"ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/handoff/evidence/openpgpcard"
	"ritueel.id/ritueel/internal/handoff/evidence/piv"
	"ritueel.id/ritueel/internal/handoff/evidence/yubico"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/wanted"
)

// flagDelegation is the name of the flag of check request that names the delegation to check the request under.
const flagDelegation = "delegation"

// checkRequestSpec is the second word request of check: the checks 1 to 9 of the hand-off contract on one
// request of the bundle, with the policy of ritueel.yaml and, when one is named, a delegation. It signs and
// writes nothing.
var checkRequestSpec = spec{
	name:      "request",
	usage:     "run the checks 1 to 9 of the hand-off contract on requests/STEM, and sign and write nothing",
	argsUsage: "STEM [--delegation NAME]",
	flags:     checkRequestFlags,
	run:       runCheckRequest,
	secrets:   opensNothing,
}

func checkRequestFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{Name: flagDelegation, Usage: "check the request under the delegation `NAME` of want/delegations; without it the rules of one delegation are not run"},
	}
}

// ceremonyLine is the line for check 10, which the person at the ceremony makes and this command does not.
const ceremonyLine = "check 10: not made here; the person at the ceremony confirms"

// pinnedCertificates is the set that the verifiers of the card stores trust. Nothing in the program assigns
// it: only the tests of this package do, to run the test vectors, whose maker is made up.
var pinnedCertificates = yubico.Bundle

// evidenceVerifiers returns the verifiers of check 7 that a command may use, one for each store. It is the one
// place where a verifier is registered for a command, and apply takes its verifiers from it too. The stores piv
// and openpgp-card are judged against the maker certificates that the program carries (package yubico); no
// flag and no file of a bundle adds to them. If the carried certificates cannot be loaded, no verifier of a card
// is registered, and such a request is not accepted. A key of the store aws-kms is read from the service (package
// cloudkms), with the role that readRoles names for its account, else with the caller's own credentials. Nothing
// is loaded and nothing connects until check 7 meets such a key.
func evidenceVerifiers(c *Call, readRoles map[string]string) map[handoff.Store]handoff.EvidenceVerifier {
	out := map[handoff.Store]handoff.EvidenceVerifier{}
	var reader kms.Connector
	if c != nil {
		reader = c.Env.KeyReader
	}
	if reader == nil {
		reader = cloudkms.NewEvidenceConnector()
	}
	if v, err := kms.New(kms.Config{Connector: reader, ReadRoles: readRoles}); err == nil {
		out[handoff.StoreKMS] = v
	}
	pinned, err := pinnedCertificates()
	if err != nil {
		return out
	}
	if v, err := piv.New(pinned); err == nil {
		out[handoff.StorePIV] = v
	}
	if v, err := openpgpcard.New(pinned); err == nil {
		out[handoff.StoreOpenPGPCard] = v
	}
	return out
}

// runCheckRequest checks the request STEM of the bundle. A wrong command line is a usage error (exit code 2).
// What stops the command from judging the request is a failure (exit code 1): a folder that is not a
// bundle, a wanted file that fails its own check, a delegation with no file, no trust set, a request whose
// files cannot be read, an error of the checker (no verifier for the store, a type whose checks are not
// built, an openpgp-subkey request that the root list or the keyring file of the newest trust set gives no
// primaries for), and a check that did not
// run, whatever the reason and whatever rule it names, with no delegation named among them (check 9 needs
// one). A request that a check refuses is exit code 3, with the code. Exit code 0 is a request that all nine
// checks passed and that Verdict.Accepted says is accepted, and no other. Nothing is written to the bundle.
func runCheckRequest(ctx context.Context, c *Call) (*Result, error) {
	if len(c.Args) != 1 {
		return nil, UsageError{Msg: "check request takes exactly one STEM, the name of a folder of requests/"}
	}
	stem := c.Args[0]
	if !handoff.ValidStem(stem) {
		return nil, UsageError{Msg: "STEM is not 1 to 63 lower-case letters, digits and hyphens, starting with a letter or a digit"}
	}
	name := ""
	if c.FlagCount(flagDelegation) > 1 {
		return nil, UsageError{Msg: "--delegation is given once: it names the one delegation to check the request under"}
	}
	if c.FlagSet(flagDelegation) {
		name = c.FlagString(flagDelegation)
		if name == "" {
			return nil, UsageError{Msg: "--delegation needs a name; leave the flag out to run no delegation rule"}
		}
		if err := wanted.ValidName(name); err != nil {
			return nil, UsageError{Msg: "--delegation: " + err.Error()}
		}
	}
	dir, err := bundleDir(c)
	if err != nil {
		return nil, err
	}
	b, err := bundle.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() {
		// The folder was opened to read it only; nothing was written, so a failed close loses nothing.
		_ = b.Close()
	}()
	checker, d, err := b.Checker(name, c.Env.Now, evidenceVerifiers(c, b.KMSReadRoles(name)))
	if err != nil {
		switch {
		case errors.Is(err, bundle.ErrPersonalSet):
			// A request is judged against the root list of a company bundle; the trust set of a personal bundle has none.
			return nil, fmt.Errorf("request %s is not judged: %w", stem, err)
		case needsPrimaries(err):
			// No request has been read yet, so the fault is the delegation: it is of the type openpgp-subkey,
			// and the newest root list pins no primary for it. The request may be of any type.
			return nil, fmt.Errorf("request %s is not accepted and not refused: %w", stem, sentenceError{
				text: fmt.Sprintf(delegationNoPrimariesSentence, jsonset.EscapeExact(name)), err: err})
		case errors.Is(err, bundle.ErrPrimaries):
			// The primaries of the newest trust set: the set pins primaries and holds no keyring file, or the
			// file is refused. The bundle's error is the plain sentence, with the set and the cause escaped and cut.
			return nil, fmt.Errorf("request %s is not accepted and not refused: %w", stem, err)
		}
		return nil, err
	}
	req, err := b.Request(stem)
	if err != nil {
		return nil, err
	}
	v, err := checker.Check(ctx, req)
	if err != nil {
		if needsPrimaries(err) && d != nil && d.Type != wanted.TypeOpenPGPSubkey {
			// The checker holds no primaries beside a delegation of another type, so an openpgp-subkey request
			// under it stops at the first check that needs them, whatever the root list pins.
			return nil, fmt.Errorf("request %s is not accepted and not refused: %w%s", stem, sentenceError{
				text: fmt.Sprintf(otherDelegationSentence, jsonset.EscapeExact(name), jsonset.EscapeExact(d.Type)), err: err}, firstNotRun(v))
		}
		return nil, checkRequestError(stem, v, err)
	}
	res, err := requestOutcome(stem, name, v)
	if line := ipRangesLine(req); line != "" {
		// The person reads the ranges in every run that did not refuse the request; a refusal names the
		// range that is not listed.
		var open *notJudged
		switch {
		case errors.As(err, &open):
			open.text = line + open.text
		case err == nil && v.Accepted():
			res.Text = line + res.Text
		}
	}
	if err == nil && v.Accepted() && attestedCard(v) != nil && (d == nil || d.Card == "") {
		res.Warnings = append([]string{cardWarning}, res.Warnings...)
	}
	return res, err
}

// cardWarning is the warning of an accepted openpgp-subkey request whose evidence is a card's, under a delegation
// that names no card: the evidence shows a card of the maker, and nothing here says whose. When a delegation names
// one, the checker compares the two serial numbers and refuses another card. The serial number of the evidence is
// not printed.
const cardWarning = "card-not-compared: the delegation names no card, so this command did not compare the serial number of the card in the evidence; any card of the maker passes"

// attestedCard returns the evidence of an accepted openpgp-subkey request when it is the attestation of a card,
// and nil otherwise. No other type of request has a delegation that can name a card.
func attestedCard(v handoff.Verdict) *handoff.Evidence {
	if v.Subkey == nil || v.Evidence == nil || v.Evidence.Serial == "" {
		return nil
	}
	return v.Evidence
}

// ipRangesLine is the line that names the permitted IP ranges of an x509-intermediate request, in the order
// of the request. It is empty for a request with none, for a request of another type and for a file that
// does not read, which a check refuses.
func ipRangesLine(r *handoff.Request) string {
	csr, ok := r.Files[handoff.FileCSR]
	if !ok {
		return ""
	}
	req, err := pki.ParseRequestFile(csr)
	if err != nil {
		return ""
	}
	var ranges []string
	for _, p := range req.NameConstraints().PermittedIP {
		ranges = append(ranges, p.String())
	}
	if len(ranges) == 0 {
		return ""
	}
	return "permitted IP ranges of the request: " + strings.Join(ranges, ", ") + "\n"
}

// attestedLine is the line of an accepted request that says what the attestation of a card shows: the firmware and
// the touch setting, which check 9 holds to the delegation only when it asks for one. A second line names the
// extensions that were not read, when there are any. It is empty for every other request.
func attestedLine(v handoff.Verdict) string {
	ev := attestedCard(v)
	if ev == nil {
		return ""
	}
	line := fmt.Sprintf("attested by the card: firmware %s, touch %s\n", jsonset.Escape(ev.Firmware), jsonset.Escape(ev.TouchPolicy))
	if unread := ev.Details[attest.DetailUnread]; unread != "" {
		line += "extensions of the attestation that were not read: " + jsonset.Escape(unread) + "\n"
	}
	return line
}

// trustSetWarning is the warning that every run printing the nine results gives, accepted, refused or not
// complete: the roots and the OpenPGP primaries of the checks were read from the newest trust set of the
// bundle, and this command does not check that set's signature file or its expiry. A run that stops before it
// has nine results gives none. In a run that is not complete it comes last, after the warnings that say which
// check did not run.
const trustSetWarning = "trust-set-unchecked: this command did not check the signature and the expiry of the trust set that the roots and the OpenPGP primaries were read from"

// The sentences of a request that this command cannot judge for want of OpenPGP primaries. Each is exit code 1
// and says that the request is neither accepted nor refused. The sentences of the primaries of the newest
// trust set are made in package bundle ([bundle.Bundle.Primaries]), which holds the name of the keyring file;
// each is of the kind [bundle.ErrPrimaries]. A file that is refused, and a set that pins primaries and holds no
// file, say so with the name of the file; the two faults of the list (more primaries than the checks take, and
// one fingerprint given to two entries) name the list and not the file, and the reader of the root list
// refuses both first.
const (
	// noPrimariesSentence is for an openpgp-subkey request when the newest root list pins no OpenPGP primary.
	noPrimariesSentence = "this command cannot judge an openpgp-subkey request: the newest root list pins no OpenPGP primary"
	// delegationNoPrimariesSentence is for a delegation of the type openpgp-subkey in the same case; it takes
	// the escaped name of the delegation.
	delegationNoPrimariesSentence = "this command cannot judge a request under the delegation %s, which is of the type openpgp-subkey: the newest root list pins no OpenPGP primary"
	// otherDelegationSentence is for an openpgp-subkey request under a delegation of another type, which the
	// checker gives no primaries, whatever the list pins; it says only that, and takes the escaped name and type
	// of the delegation.
	otherDelegationSentence = "this command cannot judge an openpgp-subkey request under the delegation %s, which is of the type %s: the checks take the OpenPGP primaries only for a delegation of the type openpgp-subkey"
)

// sentenceError is an error that reads as one plain sentence and still carries the error of the checker, for
// errors.Is.
type sentenceError struct {
	text string
	err  error
}

func (e sentenceError) Error() string { return e.text }
func (e sentenceError) Unwrap() error { return e.err }

// needsPrimaries tells whether err is the error of the checker that holds no primaries: an openpgp-subkey
// request on a checker with none (Check), or an openpgp-subkey delegation that New refuses without them
// (Checker). Both are handoff.ErrNoPrimaries; no other error is, so a clock that cannot be read, or a primary
// created after the clock, is not taken for it.
func needsPrimaries(err error) bool {
	return errors.Is(err, handoff.ErrNoPrimaries)
}

// firstNotRun is the clause that names the first check that did not run, or nothing.
func firstNotRun(v handoff.Verdict) string {
	for _, c := range v.Checks {
		if c.Status == handoff.StatusNotRun {
			return fmt.Sprintf(" (the first check that did not run is check %d)", c.N)
		}
	}
	return ""
}

// checkRequestError is the error of a check that could not decide. The request is not accepted. The text says
// which check did not run first, and, for a request that waits for a part that is not built or not given,
// says so plainly.
func checkRequestError(stem string, v handoff.Verdict, err error) error {
	where := firstNotRun(v)
	var extra string
	switch {
	case needsPrimaries(err):
		return fmt.Errorf("request %s is not accepted and not refused: %w%s", stem, sentenceError{text: noPrimariesSentence, err: err}, where)
	case errors.Is(err, handoff.ErrNoVerifier):
		extra = "; this command has no verifier for the store of this request"
	case errors.Is(err, handoff.ErrTypeNotBuilt):
		extra = "; this command cannot judge a request of this type yet"
	}
	return fmt.Errorf("request %s is not accepted and not refused: %w%s%s", stem, err, extra, where)
}

// notJudged is the error of a request that no check refused and that the checks did not all pass: some check
// did not run. It is exit code 1. It carries what a person needs to see all the same: the nine lines and the
// last line on standard output, and the nine results in the member checks of the object. text is for the
// text mode, checks for the JSON mode; the message is the one line of standard error and the member error.
type notJudged struct {
	msg    string
	text   string
	checks []CheckState
}

func (e *notJudged) Error() string { return e.msg }

// requestOutcome turns a verdict that came with no error into the result. It is the one place that decides
// what the verdict means: accepted only when Verdict.Accepted says so (never from Refused or Complete), a
// refusal when a check refused, and otherwise a request that was not judged in full: exit code 1, whatever
// check did not run and whatever rule it names. A verdict that is none of these and has no check that did
// not run is a fault of the program, and exit code 1 too. Every result that has the nine checks carries the
// trust-set warning; a fault of the program, which has no nine results, carries none.
func requestOutcome(stem, delegation string, v handoff.Verdict) (*Result, error) {
	checks := make([]CheckState, len(v.Checks))
	for i, ch := range v.Checks {
		checks[i] = CheckState{N: ch.N, Result: string(ch.Status)}
	}
	switch {
	case v.Accepted():
		return &Result{
			ExitCode: ExitOK,
			Warnings: []string{trustSetWarning},
			Checks:   checks,
			Text:     checkLines(v) + attestedLine(v) + "request " + stem + ": accepted\n",
		}, nil
	case v.Refused():
		code := jsonset.Escape(string(v.Code))
		n := 0
		for _, ch := range v.Checks {
			if ch.Status == handoff.StatusFailed {
				n = ch.N
				break
			}
		}
		// The warning goes with the nine results only; a refusal that came with fewer has none.
		var refusedWarnings []string
		if len(v.Checks) == 9 {
			refusedWarnings = []string{trustSetWarning}
		}
		return &Result{
			ExitCode: ExitRefused,
			Reasons:  []string{string(v.Code)},
			Warnings: refusedWarnings,
			Checks:   checks,
			Message:  fmt.Sprintf("refused: %s (check %d: %s)", v.Code, n, v.Detail),
			Text:     checkLines(v) + "request " + stem + ": refused: " + code + "\n",
		}, nil
	}
	if len(v.Checks) != 9 {
		return nil, fmt.Errorf("request %s: the checks gave neither an acceptance nor a refusal, and %d checks are not nine", stem, len(v.Checks))
	}
	var warnings []string
	var first *handoff.CheckResult
	delegationOnly := true
	for i, ch := range v.Checks {
		switch {
		case ch.Status == handoff.StatusPassed && len(ch.NotRun) == 0:
			continue
		case ch.Status != handoff.StatusNotRun && ch.Status != handoff.StatusPassed:
			return nil, fmt.Errorf("request %s: the checks gave neither an acceptance nor a refusal, and check %d did not pass or was not run", stem, ch.N)
		}
		if first == nil {
			first = &v.Checks[i]
		}
		if len(ch.NotRun) > 0 {
			w := fmt.Sprintf("check %d: rules not run: %s", ch.N, strings.Join(ch.NotRun, ", "))
			if delegation == "" && onlyDelegationRules(ch) {
				w += "; give --delegation NAME"
			}
			warnings = append(warnings, w)
		}
		if delegation != "" || !onlyDelegationRules(ch) {
			delegationOnly = false
		}
	}
	if first == nil {
		return nil, fmt.Errorf("request %s: the checks gave neither an acceptance nor a refusal", stem)
	}
	reason := fmt.Sprintf("check %d did not run", first.N)
	if len(first.NotRun) > 0 {
		reason = fmt.Sprintf("check %d did not run these rules: %s", first.N, strings.Join(first.NotRun, ", "))
	}
	if delegationOnly {
		reason = fmt.Sprintf("check %d needs a delegation; give --delegation NAME", first.N)
	}
	// The warning about the trust set comes last, after the ones that say which check did not run.
	warnings = append(warnings, trustSetWarning)
	return nil, WithWarnings(&notJudged{
		msg:    "request " + stem + " is not accepted and not refused: " + reason,
		text:   checkLines(v) + "request " + stem + ": not complete: " + jsonset.Escape(reason) + "\n",
		checks: checks,
	}, warnings...)
}

// delegationRules are the rules of check 9 that the library leaves out when no delegation is given, for every
// type of request that has one: "delegation-type" and "name-constraints" for an x509-intermediate request,
// "delegation-type" and "capability" for an openpgp-subkey request. The library does not export them
// (handoff.notRunWithoutDelegation is its one list), so this list is kept here and a test compares it with the
// names that the library returns for each type.
var delegationRules = []string{"delegation-type", "name-constraints", "capability"}

// onlyDelegationRules tells whether the rules a check did not run are all rules of one delegation, which the
// library leaves out when no delegation is given ([delegationRules]).
func onlyDelegationRules(ch handoff.CheckResult) bool {
	if len(ch.NotRun) == 0 {
		return false
	}
	for _, r := range ch.NotRun {
		if !slices.Contains(delegationRules, r) {
			return false
		}
	}
	return true
}

// checkLines is one line for each of the nine checks, in the form "check N: RESULT: NAME" with a clause for
// the rules that did not run, and then the line of check 10. The names are the fixed words of the library; the
// text goes through the escape all the same, as every text of a request does.
func checkLines(v handoff.Verdict) string {
	var b strings.Builder
	for _, ch := range v.Checks {
		fmt.Fprintf(&b, "check %d: %s: %s", ch.N, jsonset.Escape(string(ch.Status)), jsonset.Escape(ch.Name))
		if len(ch.NotRun) > 0 {
			rules := make([]string, len(ch.NotRun))
			for i, r := range ch.NotRun {
				rules[i] = jsonset.Escape(r)
			}
			fmt.Fprintf(&b, " (rules not run: %s)", strings.Join(rules, ", "))
		}
		b.WriteByte('\n')
	}
	b.WriteString(ceremonyLine)
	b.WriteByte('\n')
	return b.String()
}
