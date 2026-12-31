package ceremony

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of a ceremony that binds subkeys under the adopted key, as typed values, and the reading of it.

// sigTypeSubkeyBinding is the type of the signature that binds a subkey.
const sigTypeSubkeyBinding = 0x18

// Bindings is the member bindings of a plan that binds subkeys: the adopted key as it stands and each subkey that it gets. It holds public facts only.
type Bindings struct {
	// RootCard is the root card that signs, when the published key is the active main key.
	RootCard *files.RootSigner `json:"root_card,omitempty"`
	// Label and Fingerprint are the signing key's, and Algorithm is "RSA 4096", "ECDSA P-384" or "EdDSA Ed25519".
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	Algorithm   string `json:"algorithm"`
	// CertificateSHA256 is the digest of the certificate that the subkeys are added to: the one that the newest completed record lists.
	CertificateSHA256 string `json:"certificate_sha256"`
	// End is the end of the adopted key before this ceremony: a time, or "never".
	End string `json:"end"`
	// Extension is there when the key has ended, or ends before a subkey of the plan: the ceremony then extends the key first.
	Extension *KeyExtension `json:"extension,omitempty"`
	// Subkeys are the subkeys in the order of the signatures.
	Subkeys []PlanSubkey `json:"subkeys"`
	// CardSerial is the serial of the one card that makes keys, there only when the plan has births.
	CardSerial string `json:"card_serial,omitempty"`
	// Writes are the names of the files that a run writes beside the ceremony folder.
	Writes []string `json:"writes"`
}

// PlanSubkey is one subkey that is bound.
type PlanSubkey struct {
	// Delegation is the name of the wanted delegation, and Request the stem of the request that brought the subkey: the same name.
	Delegation string `json:"delegation"`
	Request    string `json:"request"`
	// Store is the key store that the request says, and Card the name of the card file that the delegation names. A key of the store aws-kms has no card.
	Store string `json:"store"`
	Card  string `json:"card,omitempty"`
	// Firmware and Touch are what the attestation of a key on a card says: the firmware of the card, and the touch setting of the key when it was attested.
	// They are there for the store openpgp-card and for no other. The serial number is not: the plan is made only when it is that of the card file.
	Firmware string `json:"firmware,omitempty"`
	Touch    string `json:"touch,omitempty"`
	// TouchWanted is the touch setting that the delegation asks for: on, off or cached. The plan is made only when Touch is that setting, fixed or not. It is
	// there for the store openpgp-card only, and it is empty when the delegation asks for none: Touch is then only shown.
	TouchWanted string `json:"touch_wanted,omitempty"`
	// UnreadExtensions are the object identifiers of the extensions in the attestation that the maker's arc holds and ritueel does not know, with a space
	// between two. It is there for the store openpgp-card only, and only when there is one.
	UnreadExtensions string `json:"unread_extensions,omitempty"`
	// Capability is sign or authenticate.
	Capability string `json:"capability"`
	// Fingerprint, Created and Ends are the subkey's. A key that a card makes in the ceremony has no fingerprint yet.
	Fingerprint string `json:"fingerprint,omitempty"`
	Created     string `json:"created"`
	Ends        string `json:"ends"`
}

// oidList is object identifiers in their dotted form, with a space between two.
var oidList = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+( [0-9]+(\.[0-9]+)+)*$`)

// attestedForm reports whether Firmware, Touch, TouchWanted and UnreadExtensions have the form that their store gives them. A key that a card makes in the
// ceremony has no fingerprint in the plan and is not attested yet, so it has none of them.
func (s PlanSubkey) attestedForm() bool {
	if s.Store != string(handoff.StoreOpenPGPCard) || s.Fingerprint == "" {
		return s.Firmware == "" && s.Touch == "" && s.TouchWanted == "" && s.UnreadExtensions == ""
	}
	if s.TouchWanted != "" && s.TouchWanted != strings.TrimSuffix(s.Touch, ", fixed") || s.UnreadExtensions != "" && !oidList.MatchString(s.UnreadExtensions) {
		return false
	}
	parts := strings.Split(s.Firmware, ".")
	for _, p := range parts {
		if n, err := strconv.ParseUint(p, 10, 8); err != nil || strconv.FormatUint(n, 10) != p {
			return false
		}
	}
	return len(parts) == 3 && slices.Contains([]string{"off", "on", "on, fixed", "cached", "cached, fixed"}, s.Touch)
}

// endAfter is the end of the adopted key after the ceremony: its new end when the ceremony extends it.
func (b *Bindings) endAfter() string {
	if b.Extension != nil {
		return b.Extension.End
	}
	return b.End
}

// BindSignature is one signature of a plan that binds subkeys: a self-signature by the adopted key that extends it, a binding by the adopted key, or
// the back signature of a key that a card makes. A derived signature covers such a key, so it has no digest, and a back signature names no key.
type BindSignature struct {
	N         int64  `json:"n"`
	Kind      string `json:"kind"`
	Subject   string `json:"subject"`
	Key       string `json:"key,omitempty"`
	SigType   int64  `json:"sig_type"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after,omitempty"`
	TBSSHA256 string `json:"tbs_sha256,omitempty"`
	Derived   bool   `json:"derived,omitempty"`
	// Content is what a self-signature says; a binding has none.
	Content *AdoptContent `json:"content,omitempty"`
}

// bindPlanDoc is the plan of a ceremony that binds subkeys as a typed value: exactly the members that [MakeBindingPlan] writes and [ReadPlanOut]
// accepts, no others.
type bindPlanDoc struct {
	Version          int64              `json:"version"`
	Ceremony         string             `json:"ceremony"`
	Command          string             `json:"command"`
	MadeAt           string             `json:"made_at"`
	Ritueel          *buildinfo.Program `json:"ritueel"`
	CeremonyTime     string             `json:"ceremony_time"`
	Wanted           []files.FileRef    `json:"wanted"`
	Inputs           []files.FileRef    `json:"inputs,omitempty"`
	Applies          []Change           `json:"applies"`
	LeavesOut        []LeftOut          `json:"leaves_out,omitempty"`
	LastRecordSHA256 string             `json:"last_record_sha256"`
	Root             *files.PlanRoot    `json:"root"`
	Bindings         *Bindings          `json:"bindings"`
	Births           []CardBirth        `json:"births,omitempty"`
	Touches          int64              `json:"touches,omitempty"`
	Signatures       []BindSignature    `json:"signatures"`
	BaseSequence     int64              `json:"base_sequence"`
	TrustSequence    int64              `json:"trust_sequence"`
	// CloudSigningKey is there when the one subkey is in the cloud key service. The plan is then of version 2.
	CloudSigningKey *files.CloudSigningPlan `json:"cloud_signing_key,omitempty"`
}

// version is the version of the plan: the lowest that holds its members.
func (d *bindPlanDoc) version() int64 {
	if d.CloudSigningKey != nil {
		return files.ExtendedVersion
	}
	return files.FormatVersion
}

// changeWrites are the files that a run of a change of the adopted key writes beside its ceremony folder: the two files of the request of each key that
// a card makes, then the two files of the next trust set. The place of the digest of the certificate, which no plan can hold, is a star.
func changeWrites(sequence int64, fingerprint string, born []PlanSubkey) []string {
	var out []string
	for _, s := range born {
		out = append(out, requestPath(s.Request, handoff.FileProof), requestPath(s.Request, handoff.FileSubkey))
	}
	set := trustDir + "/" + strconv.FormatInt(sequence, 10) + "-*/" + fingerprint
	return append(out, set+".asc", set+".pgp")
}

// readBindingDoc is the reading of the plan of a ceremony that binds subkeys by [ReadPlanOut]: the strict reading into the typed value, the rules of the
// shape, and the value written again. It judges the form. That the plan says what the bundle asks for is the run's to prove, which makes the plan again.
func readBindingDoc(own []byte) (*PlanOut, []byte, error) {
	var doc bindPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a ceremony that binds subkeys: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest.
func (d *bindPlanDoc) check() (*PlanOut, error) {
	switch {
	case d.Version != d.version() || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || d.Root == nil || d.Bindings == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, and a change of a key follows a record")
	case d.BaseSequence < firstTrustSequence || d.TrustSequence <= d.BaseSequence:
		return nil, errors.New("base_sequence or trust_sequence")
	}
	t, err := planTime(d.CeremonyTime)
	if err != nil {
		return nil, err
	}
	if d.Ceremony != ceremonyName(t) {
		return nil, errors.New("ceremony is not the time of the ceremony and the command")
	}
	if err := checkProgram(*d.Ritueel); err != nil {
		return nil, fmt.Errorf("ritueel: %w", err)
	}
	b := d.Bindings
	if err := b.check(t, d.TrustSequence); err != nil {
		return nil, fmt.Errorf("bindings: %w", err)
	}
	if *d.Root != *planRootWant(b.Label, b.Fingerprint, d.Root.Test, b.RootCard) {
		return nil, errors.New("root is not the adopted key, a software key that can be copied, and not the published key on the root card of the plan")
	}
	if err := checkRootSigner(b.RootCard, b.CardSerial); err != nil {
		return nil, fmt.Errorf("bindings: %w", err)
	}
	rootName, err := d.checkWanted()
	if err != nil {
		return nil, err
	}
	if err := d.checkCloudKey(); err != nil {
		return nil, err
	}
	if err := d.checkBirths(); err != nil {
		return nil, err
	}
	if err := d.checkSubkeyLists(t); err != nil {
		return nil, err
	}
	if err := d.checkLeavesOut(rootName); err != nil {
		return nil, err
	}
	return &PlanOut{
		Name:           d.Ceremony,
		Time:           t,
		Program:        *d.Ritueel,
		RootName:       rootName,
		Wanted:         slices.Clone(d.Wanted),
		Applies:        slices.Clone(d.Applies),
		LeavesOut:      slices.Clone(d.LeavesOut),
		Bindings:       b,
		CardBirths:     slices.Clone(d.Births),
		BindSignatures: slices.Clone(d.Signatures),
	}, nil
}

// planTime reads a ceremony time: whole seconds, UTC, of the years 1 to 9999.
func planTime(text string) (time.Time, error) {
	if err := files.CheckTime(text); err != nil {
		return time.Time{}, fmt.Errorf("a time %w", err)
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil || t.Year() < 1 {
		return time.Time{}, errors.New("a time is not of the years 1 to 9999")
	}
	return t.UTC(), nil
}

// check judges the member bindings.
func (b *Bindings) check(t time.Time, sequence int64) error {
	switch {
	case !isRootLabel(b.Label):
		return errors.New("label is not one upper-case letter")
	case !isLowerHex(b.Fingerprint, wanted.FingerprintLen):
		return errors.New("fingerprint is not 40 lower-case hexadecimal digits")
	case b.Algorithm != "RSA 4096" && b.Algorithm != "ECDSA P-384" && b.Algorithm != "EdDSA Ed25519":
		return errors.New("algorithm is not one that an adopted key has")
	case !files.IsDigest(b.CertificateSHA256):
		return errors.New("certificate_sha256 is not a SHA-256 digest")
	case !slices.Equal(b.Writes, changeWrites(sequence, b.Fingerprint, b.born())):
		return errors.New("writes is not the request files of the births and the two files of the next trust set")
	case len(b.Subkeys) == 0 || len(b.Subkeys) > wanted.MaxPersonalDelegations:
		return fmt.Errorf("subkeys has 1 to %d entries", wanted.MaxPersonalDelegations)
	}
	seen, last := map[string]bool{b.Fingerprint: true}, time.Time{}
	slots := map[[2]string]bool{} // the card and capability of each subkey on a card: one slot holds one key
	for i, s := range b.Subkeys {
		if s.Store == string(handoff.StoreOpenPGPCard) {
			slot := [2]string{s.Card, s.Capability}
			if slots[slot] {
				return fmt.Errorf("subkeys[%d]: two subkeys take one slot of a card", i+1)
			}
			slots[slot] = true
		}
		created, cerr := planTime(s.Created)
		ends, eerr := planTime(s.Ends)
		switch {
		case wanted.ValidName(s.Delegation) != nil || s.Request != s.Delegation:
			return fmt.Errorf("subkeys[%d]: the delegation has no valid name, or the request has another one", i+1)
		case i > 0 && s.Delegation <= b.Subkeys[i-1].Delegation:
			return errors.New("subkeys is not in the order of the names")
		case s.Store != string(handoff.StoreSoftware) && s.Store != string(handoff.StoreOpenPGPCard) && s.Store != files.StoreAWSKMS:
			return fmt.Errorf("subkeys[%d]: store is not one that a subkey has", i+1)
		case s.Store == files.StoreAWSKMS && (s.Card != "" || s.Capability != "sign"):
			return fmt.Errorf("subkeys[%d]: a key of the store aws-kms has no card, and it signs", i+1)
		case s.Store != files.StoreAWSKMS && wanted.ValidName(s.Card) != nil:
			return fmt.Errorf("subkeys[%d]: card is not a name", i+1)
		case !s.attestedForm():
			return fmt.Errorf("subkeys[%d]: firmware, touch and unread_extensions are what the attestation of a card says, touch_wanted is its touch setting or nothing, and they stand only for a key made elsewhere in the store openpgp-card", i+1)
		case s.Capability != "sign" && s.Capability != "authenticate":
			return fmt.Errorf("subkeys[%d]: capability is not sign or authenticate", i+1)
		case s.Fingerprint != "" && (!isLowerHex(s.Fingerprint, wanted.FingerprintLen) || seen[s.Fingerprint]):
			return fmt.Errorf("subkeys[%d]: fingerprint is not 40 lower-case hexadecimal digits, or stands twice", i+1)
		case cerr != nil || eerr != nil || created.After(t) || !ends.After(t):
			return fmt.Errorf("subkeys[%d]: created or ends", i+1)
		case s.Fingerprint == "" && (s.Store == string(handoff.StoreSoftware) || !created.Equal(t) || !isBirthEnd(t, ends)):
			return fmt.Errorf("subkeys[%d]: a key that the ceremony makes is on a card or in the cloud key service, made at the ceremony time and bound for the months of a subkey", i+1)
		}
		seen[s.Fingerprint] = true
		if ends.After(last) {
			last = ends
		}
	}
	return b.checkEnd(t, last)
}

// isBirthEnd says whether ends is the end of a subkey that is made at t.
func isBirthEnd(t, ends time.Time) bool {
	want, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	return err == nil && ends.Equal(want)
}

// checkEnd holds the end of the adopted key to the subkeys, the last of which ends at last: a key that ends before it is extended, and no other key is.
func (b *Bindings) checkEnd(t, last time.Time) error {
	if b.End == endNever {
		if b.Extension != nil {
			return errors.New("a key with no end is not extended")
		}
		return nil
	}
	end, err := planTime(b.End)
	if err != nil {
		return fmt.Errorf("end: %w", err)
	}
	if b.Extension == nil {
		if end.Before(last) {
			return errors.New("the key ends before a subkey and is not extended")
		}
		return nil
	}
	if err := b.Extension.check(b.Label, t, end, last); err != nil {
		return fmt.Errorf("extension: %w", err)
	}
	return nil
}

// checkWanted judges the list of wanted files and returns the name of the root file: ritueel.yaml, the file of each delegation that is applied and of the
// card that it names, want/openpgp.yaml when the bundle has it, and the root file, in path order, each once.
func (d *bindPlanDoc) checkWanted() (string, error) {
	want := map[string]bool{wanted.SettingsPath: true}
	for _, s := range d.Bindings.Subkeys {
		if s.Store == files.StoreAWSKMS {
			continue // ritueel.yaml says all of it
		}
		want[wanted.DelegationsDir+"/"+s.Delegation+".yaml"] = true
		want[wanted.CardsDir+"/"+s.Card+".yaml"] = true
	}
	root := ""
	for i, w := range d.Wanted {
		if i > 0 && w.Path <= d.Wanted[i-1].Path {
			return "", errors.New("wanted is not in path order")
		}
		name, isRoot := strings.CutPrefix(w.Path, wanted.RootsDir+"/")
		name, isYAML := strings.CutSuffix(name, ".yaml")
		switch {
		case want[w.Path]:
			delete(want, w.Path)
		case w.Path == wanted.UserIDsPath:
		case isRoot && isYAML && wanted.ValidName(name) == nil && root == "":
			root = name
		default:
			return "", fmt.Errorf("wanted[%d] is a file that the plan does not use", i+1)
		}
	}
	if len(want) > 0 || root == "" {
		return "", errors.New("wanted lacks ritueel.yaml, the root file or the file of a delegation or of its card")
	}
	return root, nil
}

// checkSubkeyLists holds applies, inputs and signatures to the subkeys: first the back signature of each key that a card makes, then the signatures of
// an extension, then one change and one binding for each subkey in its order. The inputs are the two files of each request, in path order.
func (d *bindPlanDoc) checkSubkeyLists(t time.Time) error {
	subs, born := d.Bindings.Subkeys, d.Bindings.born()
	backs := len(born)
	if len(d.Signatures) < backs {
		return errors.New("signatures lacks the back signature of a key that a card makes")
	}
	for i, s := range born {
		want := backSignature(s.Request, t)
		want.N = int64(i) + 1
		if d.Signatures[i] != want {
			return fmt.Errorf("signatures[%d] is not the derived back signature of the key at that place", i+1)
		}
	}
	before := backs
	if x := d.Bindings.Extension; x != nil {
		n, err := x.checkSignatures(d.Signatures[backs:], int64(backs), d.Bindings.Label, d.Bindings.Fingerprint, t)
		if err != nil {
			return err
		}
		before += n
	}
	if len(d.Applies) != len(subs) || len(d.Signatures) != before+len(subs) {
		return errors.New("applies and signatures have one entry for each subkey, and signatures the back signatures and those of an extension before them")
	}
	var inputs []string
	for i, s := range subs {
		if d.Applies[i] != (Change{Change: changeBind, Object: leftOutDelegationPrefix + s.Delegation}) {
			return fmt.Errorf("applies[%d] is not the binding of the subkey at that place", i+1)
		}
		sig := d.Signatures[before+i]
		want := derivedBinding(s, d.Bindings.Fingerprint, t)
		if s.Fingerprint != "" {
			want.Derived, want.TBSSHA256 = false, sig.TBSSHA256
		}
		want.N = int64(before+i) + 1
		if sig != want || (!sig.Derived && !files.IsDigest(sig.TBSSHA256)) {
			return fmt.Errorf("signatures[%d] is not the binding of the subkey at that place", before+i+1)
		}
		if s.Fingerprint != "" {
			inputs = append(inputs, requestPath(s.Request, handoff.FileProof), requestPath(s.Request, handoff.FileSubkey))
		}
	}
	slices.Sort(inputs)
	if !slices.EqualFunc(d.Inputs, inputs, func(f files.FileRef, path string) bool { return f.Path == path }) {
		return errors.New("inputs is not the two files of each request, in path order")
	}
	return nil
}

// checkLeavesOut judges leaves_out: the delegations, the encryption of the root, the key and the requests, in that order and each by name, with a reason
// of its kind, and nothing that the plan applies.
func (d *bindPlanDoc) checkLeavesOut(rootName string) error {
	if len(d.LeavesOut) > wanted.MaxPersonalDelegations+2+maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	applied := map[string]bool{}
	for _, s := range d.Bindings.Subkeys {
		applied[leftOutDelegationPrefix+s.Delegation] = true
		applied["requests/"+s.Request] = true
	}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		stage, name, ok := bindLeftOutPlace(l, rootName)
		if !ok || applied[l.Object] {
			return fmt.Errorf("leaves_out[%d] is not something that this plan leaves out, with the reason of its kind", i+1)
		}
		if stage < prevStage || (stage == prevStage && name <= prevName) {
			return errors.New("leaves_out is not in its order")
		}
		prevStage, prevName = stage, name
	}
	return nil
}

// bindLeftOutPlace tells which kind of thing an entry of leaves_out names and its name, and whether the entry has a reason of its kind.
func bindLeftOutPlace(l LeftOut, rootName string) (stage int, name string, ok bool) {
	if n, found := strings.CutPrefix(l.Object, leftOutDelegationPrefix); found {
		return 0, n, wanted.ValidName(n) == nil && (l.Reason == bindLeftNoRequest || leftBound(l.Reason) || l.Reason == bindLeftLost || l.Reason == bindLeftCard || leftComing(l.Reason) ||
			l.Reason == bindLeftCloudAlone || l.Reason == bindLeftCloudBound)
	}
	switch l.Object {
	case rootName + "/" + leftOutEncryptionWord:
		return 1, "", l.Reason == bindLeftEncryption || l.Reason == encryptionLater || leftComing(l.Reason)
	case rootName + "/" + leftOutKeyWord:
		return 2, "", l.Reason == bindLeftKey || l.Reason == bindLeftEnd
	}
	if n, found := strings.CutPrefix(l.Object, "requests/"); found {
		return 3, n, fsx.CheckName(n) == nil && (l.Reason == bindLeftNoDelegation || l.Reason == bindLeftAnswered)
	}
	return 0, "", false
}

// Binds reports whether the plan binds subkeys under the adopted key: it holds the member bindings.
func (p *PlanOut) Binds() bool { return p != nil && p.Bindings != nil }

// ChangesKey reports whether the plan is a change of the adopted key of a personal bundle, a ceremony after the adoption that is run by [run.runChange].
// A renewal of the keys under the published key is one.
func (p *PlanOut) ChangesKey() bool {
	return p.Binds() || p.MakesEncryptionKey() || p.ChangesSubkeys() || p.Renews()
}
