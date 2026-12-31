package ceremony

import (
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/pki"
	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is the plan of the make of an encryption key: its typed value, the making and the reading of it.

// encryptionWrites is the place of a new backup in the member writes: its name holds the fingerprint of a key that does not exist yet.
const encryptionWrites = files.SealedEncryptionDir + "/*.age"

// EncryptionMake is the member encryption_key of the plan of a make (see [files.EncryptionKey]), with its extension typed.
type EncryptionMake struct {
	// Label and Fingerprint are those of the adopted key, and CertificateSHA256 the digest of the certificate that the subkey is added to.
	Label             string `json:"label"`
	Fingerprint       string `json:"fingerprint"`
	CertificateSHA256 string `json:"certificate_sha256"`
	// RootCard is the root card that signs, when the published key is the active main key.
	RootCard   *files.RootSigner `json:"root_card,omitempty"`
	Generation int64             `json:"generation"`
	Algorithm  string            `json:"algorithm"`
	KDF        string            `json:"kdf"`
	// Created is the creation time of the subkey, which its fingerprint is made from: the ceremony time of the plan, or that of the stopped make
	// which this one finishes. Ends counts from the ceremony time of this plan.
	Created string `json:"created"`
	Ends    string `json:"ends"`
	// Extension is there when the adopted key ends before the subkey: the ceremony then extends the key first.
	Extension *KeyExtension `json:"extension,omitempty"`
	Writes    []string      `json:"writes"`
	// Finishes is the backup of a stopped make that this one finishes, nil for a new key.
	Finishes *files.FileRef `json:"finishes,omitempty"`
}

// encryptionPlanDoc is the plan of a make as a typed value: exactly the members that [MakeEncryptionPlan] writes and [ReadPlanOut] accepts.
type encryptionPlanDoc struct {
	Version          int64              `json:"version"`
	Ceremony         string             `json:"ceremony"`
	Command          string             `json:"command"`
	MadeAt           string             `json:"made_at"`
	Ritueel          *buildinfo.Program `json:"ritueel"`
	CeremonyTime     string             `json:"ceremony_time"`
	Wanted           []files.FileRef    `json:"wanted"`
	Applies          []Change           `json:"applies"`
	LeavesOut        []LeftOut          `json:"leaves_out,omitempty"`
	LastRecordSHA256 string             `json:"last_record_sha256"`
	Root             *files.PlanRoot    `json:"root"`
	EncryptionKey    *EncryptionMake    `json:"encryption_key"`
	Signatures       []BindSignature    `json:"signatures"`
	BaseSequence     int64              `json:"base_sequence"`
	TrustSequence    int64              `json:"trust_sequence"`
}

// encryptionPlanned is the plan of a make with what its signatures are made from.
type encryptionPlanned struct {
	out *PlanOut
	key *openpgp.ForeignKey
	// extend is the extension of the key that is signed first, nil when the key is not extended.
	extend *extensionPlan
}

// MakeEncryptionPlan builds the plan of the make of an encryption key from a Found that [Find] made with that change. It reads the clock once, needs no
// key, opens no backup and writes nothing.
func MakeEncryptionPlan(f *Found, env Env) (*PlanOut, error) {
	e, err := makeEncryptionPlan(f, env)
	if err != nil {
		return nil, err
	}
	return e.out, nil
}

func makeEncryptionPlan(f *Found, env Env) (*encryptionPlanned, error) {
	if !f.MakesEncryptionKey() || f.Key == nil || f.Facts == nil || f.State == nil {
		return nil, errors.New("there is no encryption key to make, so there is no plan")
	}
	t, err := env.now()
	if err != nil {
		return nil, err
	}
	program, err := env.program()
	if err != nil {
		return nil, fmt.Errorf("the digest of the program cannot be computed, so no plan is made: %w", err)
	}
	fk, err := bindingKey(f, t)
	if err != nil {
		return nil, err
	}
	ends, err := pki.AddMonths(t, pki.IntermediateValidityMonths)
	if err != nil {
		return nil, fmt.Errorf("the end of the subkey cannot be computed: %w", err)
	}
	st, due := f.Key, f.encryption
	signer := f.rootSigner()
	key := &EncryptionMake{
		Label: st.Label, Fingerprint: st.Fingerprint, CertificateSHA256: st.CertificateSHA256, RootCard: signer, Generation: due.generation,
		Algorithm: files.EncryptionAlgorithm, KDF: files.EncryptionKDF, Created: timeText(t), Ends: timeText(ends),
	}
	sequence := f.Facts.NextSequence()
	key.Writes = changeWrites(sequence, st.Fingerprint, nil)
	// made is when the key of the plan is made: now, or when the stopped make made it
	made := t
	if c := due.finishes; c != nil {
		created, err := planTime(c.Created)
		if err != nil {
			return nil, ownErr(err, "the creation time of the stopped make cannot be read again; nothing was written")
		}
		if created.After(t) {
			return nil, refused(ReasonTimeBeforeKey, "the ceremony time %s is before the key of the stopped make was made (%s): check the clock of this machine", timeText(t), c.Created)
		}
		made, key.Created, key.Finishes = created, c.Created, &files.FileRef{Path: c.Path, SHA256: c.SHA256}
	} else {
		key.Writes = append([]string{encryptionWrites}, key.Writes...)
	}
	doc := &encryptionPlanDoc{
		Version:          files.FormatVersion,
		Ceremony:         ceremonyName(t),
		Command:          files.CommandApply,
		MadeAt:           timeText(t),
		Ritueel:          &program,
		CeremonyTime:     timeText(t),
		Wanted:           wantedRefs(f.Wanted),
		Applies:          slices.Clone(f.Applies),
		LeavesOut:        slices.Clone(f.LeavesOut),
		LastRecordSHA256: f.State.End,
		Root:             planRoot(st, signer),
		EncryptionKey:    key,
		BaseSequence:     f.Facts.TrustSequence,
		TrustSequence:    sequence,
	}
	out := &encryptionPlanned{key: fk}
	if out.extend, err = planExtension(st, fk, f.Root, f.wantedEnd, ends, t); err != nil {
		return nil, err
	}
	if x := out.extend; x != nil {
		key.Extension = x.doc
		doc.Signatures = slices.Clone(x.sigs)
		doc.LeavesOut = f.leavesOutAfter(x.end)
	}
	cert, digest := signingCert(st)
	if err := checkEncryptionRoom(cert, digest, fk, len(doc.Signatures), made, t, key.Finishes == nil); err != nil {
		return nil, err
	}
	doc.Signatures = append(doc.Signatures, encryptionBinding(key, t))
	for i := range doc.Signatures {
		doc.Signatures[i].N = int64(i) + 1
	}
	raw, err := canonjson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("the plan cannot be written: %w", err)
	}
	if out.out, err = ReadPlanOut(raw); err != nil {
		return nil, err
	}
	if signer != nil && out.extend != nil {
		out.out.keyEnded = timeText(st.End)
	}
	return out, nil
}

// checkEncryptionRoom refuses a binding that could not be signed or merged, as a certificate with no room for one more subkey after extension new
// self-signatures, and, when sealed, a certificate whose secret block would not fit in a backup: before anybody is asked for a passphrase. A finish
// is not sealed: its backup exists already, with the block inside. The key is new or closed in its backup, so a placeholder of the same size, made
// at the time made, stands for it and is thrown away. at is the ceremony time.
func checkEncryptionRoom(cert []byte, digest string, fk *openpgp.ForeignKey, extension int, made, at time.Time, sealed bool) error {
	fail := func(err error) error {
		return ownErr(err, "whether the new subkey and its backup would fit could not be found out; nothing was written")
	}
	held, err := openpgp.ParseHeldDigest(digest)
	if err != nil {
		return fail(err)
	}
	scalar, err := openpgp.GenerateEncryptionScalar(rand.Reader)
	if err != nil {
		return fail(err)
	}
	defer clear(scalar)
	sub, err := openpgp.NewEncryptionSubkey(scalar, made)
	if err != nil {
		return fail(err)
	}
	if err := encryptionRoom(fk, sub, at, extension); err != nil {
		return refused(ReasonBindingRefused, "the encryption subkey cannot be bound: %s", errText(err))
	}
	if !sealed {
		return nil
	}
	n, err := openpgp.EncryptionSecretBlockMaxLen(cert, held, sub)
	if err != nil {
		return fail(err)
	}
	if !encryptionBlockFits(n) {
		return refused(ReasonBackupTooLarge, "a backup of the encryption key of this certificate would be too large: its user ID or a signature of it is too long")
	}
	return nil
}

// encryptionBinding is the one binding of a make, without its number. It covers a key that the run makes or takes from a backup, so it is derived.
func encryptionBinding(k *EncryptionMake, t time.Time) BindSignature {
	return BindSignature{Kind: files.KindSubkeyBinding, Subject: k.Label, Key: k.Fingerprint, SigType: sigTypeSubkeyBinding, NotBefore: timeText(t), NotAfter: k.Ends, Derived: true}
}

// MakesEncryptionKey reports whether the plan makes an encryption key: it holds the member encryption_key.
func (p *PlanOut) MakesEncryptionKey() bool { return p != nil && p.EncryptionKey != nil }

// readEncryptionDoc is the reading of the plan of a make by [ReadPlanOut]. files.ReadPlan judged the members that the plan of a make has.
func readEncryptionDoc(own []byte) (*PlanOut, []byte, error) {
	var doc encryptionPlanDoc
	if err := strictjson.Unmarshal(own, &doc, strictjson.Options{MaxBytes: strictjson.DefaultMaxBytes}); err != nil {
		return nil, nil, fmt.Errorf("the plan has a member that this version does not make, or a member of the wrong form: %w", err)
	}
	out, err := doc.check()
	if err != nil {
		return nil, nil, fmt.Errorf("the plan is not the plan of a make of an encryption key: %w", err)
	}
	again, err := canonjson.Marshal(&doc)
	if err != nil {
		return nil, nil, fmt.Errorf("the plan cannot be written again: %w", err)
	}
	return out, again, nil
}

// check judges the typed plan against its shape and returns the PlanOut without the bytes and the digest. The end of the key before the ceremony is not
// in the plan: that an extension is needed is the run's to prove, which makes the plan again.
func (d *encryptionPlanDoc) check() (*PlanOut, error) {
	k := d.EncryptionKey
	switch {
	case d.Version != files.FormatVersion || d.Command != files.CommandApply:
		return nil, errors.New("version or command")
	case d.Ritueel == nil || d.Root == nil || k == nil:
		return nil, errors.New("a member is missing")
	case d.MadeAt != d.CeremonyTime:
		return nil, errors.New("made_at and ceremony_time are not one instant")
	case !files.IsDigest(d.LastRecordSHA256):
		return nil, errors.New("last_record_sha256 is not a SHA-256 digest, and a change of a key follows a record")
	case d.BaseSequence < firstTrustSequence || d.TrustSequence <= d.BaseSequence:
		return nil, errors.New("base_sequence or trust_sequence")
	case !isRootLabel(k.Label) || !isLowerHex(k.Fingerprint, wanted.FingerprintLen) || !files.IsDigest(k.CertificateSHA256):
		return nil, errors.New("encryption_key does not name an adopted key")
	case *d.Root != *planRootWant(k.Label, k.Fingerprint, d.Root.Test, k.RootCard):
		return nil, errors.New("root is not the adopted key, a software key that can be copied, and not the published key on the root card of the plan")
	}
	if err := checkRootSigner(k.RootCard, ""); err != nil {
		return nil, fmt.Errorf("encryption_key: %w", err)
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
	created, cerr := planTime(k.Created)
	ends, eerr := planTime(k.Ends)
	writes := changeWrites(d.TrustSequence, k.Fingerprint, nil)
	if k.Finishes == nil {
		writes = append([]string{encryptionWrites}, writes...)
	}
	switch {
	case cerr != nil || eerr != nil || !isBirthEnd(t, ends):
		return nil, errors.New("created or ends is not a time, or ends is not the months of a subkey after the ceremony")
	case created.After(t) || k.Finishes == nil && !created.Equal(t):
		return nil, errors.New("created is not the ceremony time, or, when finishing, a time before it")
	case !slices.Equal(k.Writes, writes):
		return nil, errors.New("writes is not a new backup, unless one is finished, and the two files of the next trust set")
	}
	rootName, err := d.checkWanted()
	if err != nil {
		return nil, err
	}
	if !slices.Equal(d.Applies, []Change{{Change: changeMakeEncryption, Object: rootName + files.EncryptionObjectSuffix}}) {
		return nil, errors.New("applies is not the make of the encryption key of the root")
	}
	if err := d.checkSignatures(t, ends); err != nil {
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
		EncryptionKey:  k,
		BindSignatures: slices.Clone(d.Signatures),
	}, nil
}

// checkWanted judges the list of wanted files and returns the name of the root file: ritueel.yaml, want/openpgp.yaml when the bundle has it, and the
// root file, in path order.
func (d *encryptionPlanDoc) checkWanted() (string, error) {
	bad := errors.New("wanted is not ritueel.yaml, the user IDs when the bundle has them and the root file, in path order")
	root, settings := "", false
	for i, w := range d.Wanted {
		if i > 0 && w.Path <= d.Wanted[i-1].Path {
			return "", bad
		}
		name, isRoot := strings.CutPrefix(w.Path, wanted.RootsDir+"/")
		name, isYAML := strings.CutSuffix(name, ".yaml")
		switch {
		case w.Path == wanted.SettingsPath:
			settings = true
		case w.Path == wanted.UserIDsPath:
		case isRoot && isYAML && wanted.ValidName(name) == nil && root == "":
			root = name
		default:
			return "", bad
		}
	}
	if !settings || root == "" {
		return "", bad
	}
	return root, nil
}

// checkSignatures holds signatures to the self-signatures of an extension, when there is one, and the one binding after them.
func (d *encryptionPlanDoc) checkSignatures(t, ends time.Time) error {
	k := d.EncryptionKey
	before := 0
	if x := k.Extension; x != nil {
		if err := x.check("", t, time.Time{}, ends); err != nil {
			return fmt.Errorf("extension: %w", err)
		}
		n, err := x.checkSignatures(d.Signatures, 0, k.Label, k.Fingerprint, t)
		if err != nil {
			return err
		}
		before = n
	}
	want := encryptionBinding(k, t)
	want.N = int64(before) + 1
	if len(d.Signatures) != before+1 || d.Signatures[before] != want {
		return errors.New("signatures is not those of an extension and the one derived binding after them")
	}
	return nil
}

// checkLeavesOut judges leaves_out: the delegations, the key and the requests, as the plan of a binding leaves them out. The encryption of the root is
// what the plan applies, so it is not among them.
func (d *encryptionPlanDoc) checkLeavesOut(rootName string) error {
	if len(d.LeavesOut) > wanted.MaxPersonalDelegations+1+maxRequestNames {
		return errors.New("leaves_out is longer than a plan leaves out")
	}
	prevStage, prevName := -1, ""
	for i, l := range d.LeavesOut {
		stage, name, ok := bindLeftOutPlace(l, rootName)
		if !ok || l.Object == rootName+files.EncryptionObjectSuffix {
			return fmt.Errorf("leaves_out[%d] is not something that this plan leaves out, with the reason of its kind", i+1)
		}
		if stage < prevStage || (stage == prevStage && name <= prevName) {
			return errors.New("leaves_out is not in its order")
		}
		prevStage, prevName = stage, name
	}
	return nil
}
