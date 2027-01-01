package personalstate

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalset"
)

// MaxCompletedApplies is the most completed applies, the set-ups and the loads of cards, the adoptions of root cards and every revoke
// aside, that [ReadFacts] takes, and MaxCardSetups the most completed set-ups of cards. [MaxCardAdoptions] bounds the adoptions of root cards,
// [MaxCardLoads] the loads, and [MaxEncryptionKeys] the backups of
// encryption keys. A history that holds more is its own case ([ErrTooManyApplies], [ErrTooManyCardSetups],
// [ErrTooManyCardLoads], [ErrTooManyEncryptionKeys]) and not a fault of a read: the person is not told a thing that was not
// looked at, and nothing is said to be damaged.
const (
	MaxCompletedApplies = 64
	MaxCardSetups       = 64
)

// HistoryTooLongWords are the fixed words of a history that holds more completed ceremonies than this version reads: nothing is damaged, and nothing of the
// key is shown.
const HistoryTooLongWords = "the history of this bundle holds more completed ceremonies than this version reads"

// ErrTooManyApplies is the cause of the fault of a history with more than [MaxCompletedApplies] completed applies.
var ErrTooManyApplies = errors.New("the history holds more completed applies than this version reads")

// ErrTooManyCardSetups is the cause of the fault of a history with more than [MaxCardSetups] completed set-ups of cards. It
// wraps [ErrTooManyApplies]: a reader of that cause takes both as a history that is too long.
var ErrTooManyCardSetups = fmt.Errorf("%w: it holds too many set-ups of cards", ErrTooManyApplies)

// Kind says what a record of the chain is, for the state of a personal bundle.
type Kind uint8

// The kinds of a record of the chain.
const (
	// KindOther is every record that is none of those below: a completed apply of another change (a test root), a declined record, a
	// completed apply whose list of changes cannot be read, or one that holds changes that are not of one kind.
	KindOther Kind = iota
	// KindClose is a closing record: it settles an attempt and changes nothing else.
	KindClose
	// KindAdoption is a completed apply whose one change is adopt.
	KindAdoption
	// KindIdentity is a completed apply whose one change is identity: a change of the user IDs of the adopted key.
	KindIdentity
	// KindBinding is a completed apply whose changes are all bind-subkey: one or more new subkeys of the adopted key.
	KindBinding
	// KindSetup is a completed apply whose one change is set-card-secret: the set-up of a card. It changes nothing of the key.
	KindSetup
	// KindEncryption is a completed apply whose one change is make-encryption-key: a new encryption subkey of the adopted key.
	KindEncryption
	// KindCardLoad is a completed apply whose one change is load-encryption-key: a card gets the encryption key. It changes nothing
	// of the key.
	KindCardLoad
	// KindBirth is a completed apply that lists the root.json of a main key and a trust set with several keys: new main keys
	// were born on root cards (record 0008, rule 19). It is found by the files that the record lists.
	KindBirth
	// KindCardAdoption is a completed apply that holds card_adoption: a root card gets new secrets. It changes nothing of the key.
	KindCardAdoption
	// KindRevocation is a completed apply whose changes are all revoke-subkey and whose trust set has several keys: subkeys of the
	// published or of the adopted key are revoked.
	KindRevocation
	// KindTakeover is a completed revoke of a main key: its certificate gets the revocation that was made at its birth or
	// its adoption. When it is the published key, the standby takes over (record 0008, rule 31). The adopted key alone in
	// its bundle ends in this way too.
	KindTakeover
	// KindCardAnswer is a completed apply that holds card_secrets_answer: a second bundle gets a copy of the secrets of a root card. It changes
	// nothing of the key.
	KindCardAnswer
	// KindRenewal is a completed apply whose changes are all renew: what stands is signed again with a later end. No key,
	// subkey or delegation is new.
	KindRenewal
	// KindNamedKeys is a completed apply that adds subkeys which a copy elsewhere had: its changes are add-subkey, and after
	// them any number of revoke-subkey. Its trust set has several keys.
	KindNamedKeys
)

// IsChange tells whether the kind is a change of the adopted key: a ceremony after the adoption that writes the next trust set.
// Beside that set, only a make of an encryption key writes a file: its backup.
func (k Kind) IsChange() bool {
	return k == KindIdentity || k == KindBinding || k == KindEncryption || k == KindBirth || k == KindRevocation || k == KindTakeover || k == KindRenewal || k == KindNamedKeys
}

// Words names a completed ceremony of the adopted key in fixed words that a person reads.
func (k Kind) Words() string {
	switch k {
	case KindAdoption:
		return "the adoption of the key"
	case KindBinding:
		return "an addition of subkeys"
	case KindSetup:
		return "a set-up of a card"
	case KindEncryption:
		return "an addition of an encryption subkey"
	case KindCardLoad:
		return "a load of the encryption key"
	case KindBirth:
		return "the birth of new main keys"
	case KindCardAdoption:
		return "an adoption of a root card"
	case KindCardAnswer:
		return "an answer to a request for card secrets"
	case KindRevocation:
		return "a revocation of subkeys"
	case KindTakeover:
		return "a revocation of a main key"
	case KindRenewal:
		return "a renewal"
	case KindNamedKeys:
		return "an addition of subkeys that a copy had"
	}
	return "a change of the user IDs"
}

// KindOf classifies a record that was read: a closing record, a completed apply with one change adopt, a completed apply with one change
// identity, a completed apply whose changes, one or more, are all bind-subkey, a completed apply with one change set-card-secret,
// make-encryption-key or load-encryption-key, or anything else.
func KindOf(rec *files.Record) Kind {
	if rec.Command == files.CommandClose && rec.Outcome == files.OutcomeClosed {
		return KindClose
	}
	if rec.Command == files.CommandRevoke && rec.Outcome == files.OutcomeCompleted && !rec.RevokesCompanyKey() && rec.Revokes != nil {
		return KindTakeover
	}
	if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
		return KindOther
	}
	if _, ok := rec.AdoptedCard(); ok {
		return KindCardAdoption
	}
	if rec.CardSecretsAnswer != nil {
		return KindCardAnswer
	}
	// A birth has its change word and its files. A record with one and not the other is of no kind.
	kind := kindOfChanges(rec)
	if (kind == KindBirth) != birthRecord(rec) || (kind == KindRevocation || kind == KindNamedKeys) && !severalRecord(rec) {
		return KindOther
	}
	return kind
}

// addedSubkeys is the number of changes add-subkey that the changes start with.
func addedSubkeys(changes []files.AppliedChange) int {
	n := 0
	for n < len(changes) && changes[n].Change == files.ChangeAddSubkey {
		n++
	}
	return n
}

// kindOfChanges is the kind that the changes of a completed apply say.
func kindOfChanges(rec *files.Record) Kind {
	changes, err := rec.Changes()
	if err != nil || len(changes) == 0 {
		return KindOther
	}
	if n := addedSubkeys(changes); n > 0 && !slices.ContainsFunc(changes[n:], func(c files.AppliedChange) bool { return c.Change != files.ChangeRevokeSubkey }) {
		return KindNamedKeys
	}
	if slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Change != changes[0].Change }) {
		return KindOther
	}
	switch {
	case changes[0].Change == files.ChangeBindSubkey:
		return KindBinding
	case changes[0].Change == files.ChangeRevokeSubkey:
		return KindRevocation
	case changes[0].Change == files.ChangeRenew:
		return KindRenewal
	case changes[0].Change == files.ChangeMakeMainKey:
		if _, ok := files.MainKeyLabels(rec.Applied); ok {
			return KindBirth
		}
		return KindOther
	case len(changes) != 1:
		return KindOther
	case changes[0].Change == files.ChangeAdopt:
		return KindAdoption
	case changes[0].Change == files.ChangeIdentity:
		return KindIdentity
	case changes[0].Change == files.ChangeSetCardSecret:
		return KindSetup
	case changes[0].Change == files.ChangeMakeEncryptionKey:
		return KindEncryption
	case changes[0].Change == files.ChangeLoadEncryptionKey:
		return KindCardLoad
	}
	return KindOther
}

// closedBirth returns the member main_key_birth of the plan of the closed attempt of the closing record, nil when the attempt was not a birth of main
// keys. An attempt that names a root was not one. Every other attempt says nothing of its kind, so its plan must be read: an attempt or a plan that
// cannot be read is a fault, never "not a birth".
func closedBirth(fsys fsx.FS, rec *files.Record) (*files.MainKeyBirthPlan, error) {
	words := fmt.Sprintf("the closed attempt history/%s cannot be read whole, so it cannot be known that it was not a birth of main keys; "+
		"restore its %s and %s from a copy of the bundle", rec.Closes.Ceremony, files.AttemptFile, files.PlanFile)
	b, err := fsx.ReadFile(fsys, "history/"+rec.Closes.Ceremony+"/"+files.AttemptFile)
	if err != nil {
		return nil, fault(StageFiles, err, "%s", words)
	}
	attempt, err := files.ReadAttempt(b)
	if err != nil || files.Digest(b) != rec.Closes.AttemptSHA256 {
		return nil, fault(StageFiles, err, "%s", words)
	}
	if attempt.Root != "" {
		return nil, nil
	}
	plan, err := planAt(fsys, rec.Closes.Ceremony, attempt.PlanSHA256, words)
	if err != nil {
		return nil, fault(StageFiles, err, "%s", words)
	}
	return plan.MainKeyBirth, nil
}

// Completed is a record of a completed apply.
type Completed struct {
	// Folder is the ceremony folder of the record, and SHA256 its digest.
	Folder, SHA256 string
	Kind           Kind
	// Standby is true for the birth of one new standby key.
	Standby bool
	// TrustSequence is the trust sequence that the record names, 0 when it names none.
	TrustSequence int64
}

// AnsweredCardSecrets is the record of one completed answer to a request for card secrets, and the folder of its ceremony.
type AnsweredCardSecrets struct {
	files.CardSecretsAnswer
	Ceremony string
}

// Facts are what the history of a bundle says of the ceremonies of a personal bundle, worked out from the one [history.Inspection] and the
// records of its chain. They are the whole of what the next apply needs of the history; nothing here was held to the files of the key.
type Facts struct {
	// Adoptions, Changes, Others and Closes count the records of the chain by [Kind]: the completed adoptions, the completed changes of the
	// adopted key (its user IDs or its subkeys), every other record that is not a closing record, and the closing records.
	Adoptions, Changes, Others, Closes int
	// FirstBirths counts the completed births that say that the person had no key before (record 0027). Each is in Changes too. Such a birth
	// is what the key of a bundle starts with in place of an adoption, and a birth that does not say so never is.
	FirstBirths int
	// CompletedApplies counts the records of a completed apply of any kind but the set-up of a card and the load of one, which
	// Setups and LoadCount count. Neither is a ceremony of the key: each is in none of the other members, and it never stands in
	// the way of a later apply. A revoke is not counted here: it is in Changes.
	CompletedApplies, Setups, LoadCount int
	// Cards are the sealed files of each card that a set-up was recorded for, by its name and serial. It is nil when there is none.
	Cards map[CardID]CardSealed
	// RootCards are the sealed files of the adoptions of root cards, by the serial of the card. It is nil when there is none.
	RootCards map[string]RootCardSealed
	// CardAnswers are the completed answers to requests for card secrets, in the order of the chain.
	CardAnswers []AnsweredCardSecrets
	// Encryption are the encryption keys, and Loads what each card was last loaded with since its newest set-up. Loads is nil when
	// there is none.
	Encryption Encryption
	Loads      map[CardID]CardLoaded
	// named are the keys that the loads of each serial named, the newest first: see [Facts.OlderOf].
	named map[string][]files.LoadKey
	// Open are the ceremony folders that hold an attempt that no record and no closing record settles.
	Open []string
	// End is the digest of the end of the chain, "" when there is no record, and Records their count. The end is a closing record when one
	// follows the newest completed record.
	End     string
	Records int
	// Newest is the newest completed record of the chain, and HasNewest is false when the chain holds none. It is not the end of the chain when a
	// closing record follows it.
	Newest    Completed
	HasNewest bool
	// NewestWanted are the wanted files that the record of the newest completed record lists, with their digests: the files that the ceremony was
	// made from, whose copies stand in the folder of that ceremony.
	NewestWanted []files.FileRef
	// TrustSequence is the highest trust sequence that a completed record names, 0 when there is none: the sequence that a plan for a change is
	// made against.
	TrustSequence int64
	// ClosedBirths are the ceremony folders of the closed attempts of a birth of main keys, in the order of the chain.
	ClosedBirths []string
	// ClosedFiles are the files under roots/ that the closing records of those attempts list and that a birth of
	// their plans writes. They are not files of a key of the bundle. ClosedLabels are the labels of those plans.
	ClosedFiles, ClosedLabels []string
	// HalfBorn are the slots of root cards that may still hold a key of a closed birth. A completed birth takes out the
	// slots of its keys. A slot has one entry, also when two closed births used it: the later one takes the entry when it
	// made or deleted a key there. [ClosedAttempt.Settled] says what it means for a closed birth to have no entry.
	HalfBorn []HalfBornSlot
	// Closed are the attempts that the closing records settled, in the order of the chain, and Chain the digests of every record.
	Closed []ClosedAttempt
	Chain  []string
	// ClosedSequence is the highest number of a closed set that a closing record lists, 0 when none lists one. A closed set is not trust, and its number is
	// never used again: see [Facts.NextSequence].
	ClosedSequence int64

	// Bound are the objects of every change bind-subkey that a completed record lists, in the order of the chain: the delegations that have their
	// subkey, as delegations/<name>.
	Bound []string

	// orphan is true when a record of a change of the key stands in the chain before any record that the key starts with: see [Facts.starts].
	orphan bool
	// severalKeys is true when a completed record lists a trust set with several keys.
	severalKeys bool

	completed []completedRecord
	// ran are the ceremonies that completed applies and closing records name, and keyUnder the main key, by
	// fingerprint, of each backup that a completed make left.
	ran      []ranCeremony
	keyUnder map[files.FileRef]string
}

// completedRecord is a completed record that was read, with the digest the chain gives for it. closedBefore is the highest number of a closed set that a closing
// record before it in the chain lists, 0 when none does.
type completedRecord struct {
	info         Completed
	rec          *files.Record
	closedBefore int64
}

// BornBeside are the revocations that the record of the birth of the main key with the label lists, of every key that
// the birth made: each is one file that the birth wrote outside the bundle. It is nil when no birth made such a key.
func (f *Facts) BornBeside(label string) []files.RevocationEntry {
	for _, c := range slices.Backward(f.completed) {
		if c.info.Kind == KindBirth && slices.ContainsFunc(c.rec.Revocations, func(e files.RevocationEntry) bool { return e.Label == label }) {
			return slices.Clone(c.rec.Revocations)
		}
	}
	return nil
}

// NextSequence is the trust sequence that the next change of the key takes: the next number that no set uses, the highest of every set that a record lists,
// completed or closed, and one more. The sequence of the newest completed set stays the base that the change is made on ([Facts.TrustSequence]). With no closed
// set it is the base plus one.
func (f *Facts) NextSequence() int64 { return max(f.TrustSequence, f.ClosedSequence) + 1 }

// ended reports whether a completed record of revoke names the main key with the fingerprint.
func (f *Facts) ended(fingerprint string) bool {
	return slices.ContainsFunc(f.completed, func(c completedRecord) bool {
		return c.info.Kind == KindTakeover && c.rec.Revokes.Fingerprint == fingerprint
	})
}

// ReadFacts reads the records of the chain of a history that was judged clean and whose order was settled (the State of its inspection), once
// each, and returns the facts. The digest of every record that is read is held to the digest that the chain gives. More than
// [MaxCompletedApplies] completed applies that are no set-up, no load, no revoke and no adoption of a root card, more than [MaxCardSetups]
// set-ups, more than [MaxCardAdoptions] adoptions of root cards, more than
// [MaxCardLoads] loads ([ErrTooManyCardLoads]) or more than [MaxEncryptionKeys] backups of encryption keys
// ([ErrTooManyEncryptionKeys]) stops the walk with an error that wraps [ErrTooManyApplies]; that error is not a finding of the
// bundle. Another error is a read that failed, or an [*Error] of the stage [StageFiles].
func ReadFacts(fsys fsx.FS, hs *history.State) (*Facts, error) {
	if hs == nil {
		return nil, errors.New("personalstate: there is no state of the history")
	}
	f := &Facts{Open: hs.Unfinished, End: hs.End, Records: hs.Records}
	sealed, keys, roots := newSealedWalk(), newKeyWalk(), newRootWalk()
	for _, c := range hs.Chain {
		f.Chain = append(f.Chain, c.SHA256)
		if c.Command == files.CommandClose {
			f.Closes++
			rec, err := readChainRecord(fsys, c)
			if err != nil {
				return nil, err
			}
			if rec.Closes != nil {
				closed := ClosedAttempt{Ceremony: rec.Closes.Ceremony, Reason: rec.Closes.Reason, BeforeAdoption: f.starts() == 0}
				closed.Set, closed.SetNumber = closedSetOf(rec)
				f.ran = append(f.ran, ranCeremony{folder: rec.Closes.Ceremony, rec: rec})
				for _, a := range rec.Artifacts {
					if strings.HasPrefix(a.Path, "trust/") {
						closed.files = append(closed.files, a)
					}
					if closed.Set != "" && strings.HasPrefix(a.Path, "trust/"+closed.Set+"/") && strings.HasSuffix(a.Path, personalset.CertificateExt) {
						closed.certificate = a.SHA256
					}
				}
				birth, err := closedBirth(fsys, rec)
				if err != nil {
					return nil, err
				}
				if birth != nil {
					f.ClosedBirths = append(f.ClosedBirths, rec.Closes.Ceremony)
					// a set of several keys, or a part of one: it has no certificate of the adopted key to read
					closed.Birth, closed.certificate = true, ""
					for _, k := range birth.Keys {
						f.ClosedLabels = append(f.ClosedLabels, k.Label)
					}
					// only what a birth of this plan writes: any other file under roots/ stays unlisted
					for _, a := range rec.Artifacts {
						if birth.RootFile(a.Path) {
							f.ClosedFiles = append(f.ClosedFiles, a.Path)
						}
					}
					if f.HalfBorn, err = halfBornAfter(fsys, rec.Closes, birth, f.HalfBorn); err != nil {
						return nil, err
					}
				}
				f.ClosedSequence = max(f.ClosedSequence, closed.SetNumber)
				f.Closed = append(f.Closed, closed)
				if p := closedAdoption(fsys, rec); p != nil {
					if err := roots.closed(c.Folder, p, rec); err != nil {
						return nil, err
					}
				} else {
					if err := sealed.closed(fsys, rec); err != nil {
						return nil, err
					}
					roots.note(rec.Artifacts)
				}
				if err := keys.closed(fsys, rec); err != nil {
					return nil, err
				}
				if err := keys.closedLoad(fsys, rec); err != nil {
					return nil, err
				}
			}
			continue
		}
		revoke := c.Command == files.CommandRevoke
		if (c.Command != files.CommandApply && !revoke) || c.Outcome != files.OutcomeCompleted {
			f.Others++
			continue
		}
		rec, err := readChainRecord(fsys, c)
		if err != nil {
			return nil, err
		}
		if !revoke { // a revoke has no plan and writes no card
			f.ran = append(f.ran, ranCeremony{folder: c.Folder, rec: rec})
		}
		labels, birth := files.MainKeyLabels(rec.Applied)
		if birth {
			if err := f.settleBirth(fsys, rec); err != nil {
				return nil, err
			}
		}
		done := Completed{Folder: c.Folder, SHA256: c.SHA256, Kind: KindOf(rec), TrustSequence: rec.TrustSequence, Standby: birth && len(labels) == 1}
		if done.Kind == KindCardAdoption {
			if err := roots.completed(fsys, c.Folder, rec); err != nil {
				return nil, err
			}
			continue
		}
		if done.Kind == KindCardAnswer {
			f.CardAnswers = append(f.CardAnswers, AnsweredCardSecrets{CardSecretsAnswer: *rec.CardSecretsAnswer, Ceremony: c.Folder})
			continue
		}
		roots.note(rec.Artifacts)
		if done.Kind == KindSetup {
			if f.Setups++; f.Setups > MaxCardSetups {
				return nil, fmt.Errorf("%w: at most %d are read", ErrTooManyCardSetups, MaxCardSetups)
			}
			id, err := sealed.completed(fsys, c.Folder, rec)
			if err != nil {
				return nil, err
			}
			delete(f.Loads, id) // a card that is set up again holds no key
			continue
		}
		if done.Kind == KindCardLoad {
			if f.LoadCount++; f.LoadCount > MaxCardLoads {
				return nil, fmt.Errorf("%w: at most %d are read", ErrTooManyCardLoads, MaxCardLoads)
			}
			l, err := keys.load(fsys, c.Folder, rec)
			if err != nil {
				return nil, err
			}
			id := cardIDOf(l.Card, l.Serial)
			// A load that was made on an older set-up of the card does not count.
			if s := sealed.cards[id].Current; s != nil && l.Generation < s.Generation {
				continue
			}
			if f.Loads == nil {
				f.Loads = map[CardID]CardLoaded{}
			}
			f.Loads[id] = CardLoaded{Key: l.Key, SetupGeneration: l.Generation, Touch: l.Touch, Ceremony: c.Folder}
			continue
		}
		// A revoke is no apply, and it must be read when the history is full. History takes one for each born key at most.
		if done.Kind != KindTakeover {
			if f.CompletedApplies++; f.CompletedApplies > MaxCompletedApplies {
				return nil, fmt.Errorf("%w: at most %d are read", ErrTooManyApplies, MaxCompletedApplies)
			}
		}
		switch done.Kind {
		case KindAdoption:
			f.Adoptions++
		case KindIdentity, KindBinding, KindEncryption, KindBirth, KindRevocation, KindTakeover, KindRenewal, KindNamedKeys:
			if done.Kind == KindEncryption {
				if err := keys.completed(fsys, c.Folder, rec); err != nil {
					return nil, err
				}
			}
			f.Changes++
			if rec.NoEarlierKey { // the reader of a record takes it in a birth alone
				f.FirstBirths++
			}
			if f.starts() == 0 {
				f.orphan = true
			}
			if done.Kind == KindBinding {
				changes, err := rec.Changes() // KindOf read them already
				if err != nil {
					return nil, fault(StageFiles, err, "a record of the chain cannot be read")
				}
				for _, ch := range changes {
					f.Bound = append(f.Bound, ch.Object)
				}
			}
		default:
			f.Others++
		}
		f.severalKeys = f.severalKeys || severalRecord(rec)
		f.Newest, f.HasNewest, f.NewestWanted = done, true, slices.Clone(rec.Wanted)
		f.TrustSequence = max(f.TrustSequence, rec.TrustSequence)
		f.completed = append(f.completed, completedRecord{info: done, rec: rec, closedBefore: f.ClosedSequence})
	}
	f.Cards, f.RootCards, f.Encryption = sealed.cards, roots.cards, keys.keys
	f.Encryption.Held = keys.count
	f.named = keys.namedKeys()
	f.keyUnder = map[files.FileRef]string{}
	for file, k := range keys.made {
		f.keyUnder[file] = k.Under
	}
	return f, nil
}

// closedSetOf is the trust set that a closing record lists: the folder name and the number in it, or "" and 0 when the record lists no file of a trust set. The
// history judged the record clean, which for a personal bundle means that it lists the files of one closed set of a change and nothing else.
func closedSetOf(rec *files.Record) (set string, number int64) {
	for _, a := range rec.Artifacts {
		rest, ok := strings.CutPrefix(a.Path, "trust/")
		if !ok {
			continue
		}
		name, _, ok := strings.Cut(rest, "/")
		if !ok {
			continue
		}
		if n, ok := personalset.SetNumber(name); ok {
			return name, n
		}
	}
	return "", 0
}

// readChainRecord reads the record.json of a record of the chain and holds it to the digest that the chain gives.
func readChainRecord(fsys fsx.FS, c history.CeremonyInfo) (*files.Record, error) {
	b, err := fsx.ReadFile(fsys, "history/"+c.Folder+"/"+files.RecordFile)
	if err != nil {
		return nil, err
	}
	if files.Digest(b) != c.SHA256 {
		return nil, fault(StageFiles, nil, "a record changed while it was read")
	}
	rec, err := files.ReadRecord(b)
	if err != nil {
		return nil, fault(StageFiles, err, "a record of the chain cannot be read")
	}
	return rec, nil
}

// Phase is the state of a personal bundle as far as the history tells it: what an apply may do with it.
type Phase uint8

// The phases of a personal bundle, in the order of the refusals of apply.
const (
	// PhaseFirst: no record and no attempt. An adoption may be planned.
	PhaseFirst Phase = iota + 1
	// PhaseClosedOnly: closing records and no completed apply. An adoption may be planned, against the end of the chain.
	PhaseClosedOnly
	// PhaseOpen: an attempt is open.
	PhaseOpen
	// PhaseAdopted: one completed adoption, and nothing after it that changes the key.
	PhaseAdopted
	// PhaseChanged: one completed adoption and one or more completed changes of the key after it.
	PhaseChanged
	// PhaseAdoptedClosed: one completed adoption and closing records, and no change.
	PhaseAdoptedClosed
	// PhaseBorn: one completed birth that says that the person had no key before, and no adoption. Changes of the key and closing records may
	// follow it.
	PhaseBorn
	// PhaseOtherKind: a completed ceremony that is not the adoption of a key or a change of that key, a change with no adoption before it, or two
	// adoptions.
	PhaseOtherKind
)

// Phase says which phase the facts are in. An open attempt comes first, as it does in apply.
func (f *Facts) Phase() Phase {
	switch {
	case len(f.Open) > 0:
		return PhaseOpen
	case f.NotJudged():
		return PhaseOtherKind
	case f.FirstBirths == 1:
		return PhaseBorn
	case f.Adoptions == 1 && f.Changes > 0:
		return PhaseChanged
	case f.Adoptions == 1 && f.Closes > 0:
		return PhaseAdoptedClosed
	case f.Adoptions == 1:
		return PhaseAdopted
	case f.Closes > 0:
		return PhaseClosedOnly
	}
	return PhaseFirst
}

// NotJudged reports whether the history holds a record that the state of the key does not judge: a completed ceremony of another kind, a second adoption,
// or a change with no adoption before it. A bundle with one adoption and the changes of its key after it is judged: the newest of
// its trust sets holds the key that the records leave. The birth of a person who had no key before stands in the place of the adoption, because its
// record says so: a birth that does not say so is a change with no adoption before it.
func (f *Facts) NotJudged() bool {
	return f.Others > 0 || f.starts() > 1 || f.orphan || (f.Changes > 0 && f.starts() == 0)
}

// starts counts the records that the key of a bundle can start with: the adoptions, and the births that say that there was no key before.
func (f *Facts) starts() int { return f.Adoptions + f.FirstBirths }

// Adopted reports whether the phase is one of a bundle that holds its one completed adoption.
func (p Phase) Adopted() bool {
	return p == PhaseAdopted || p == PhaseChanged || p == PhaseAdoptedClosed
}

// HoldsKey reports whether the phase is one of a bundle that holds a main key of the person: the adopted one, or the born ones of a person who had
// no key before (record 0027).
func (p Phase) HoldsKey() bool { return p.Adopted() || p == PhaseBorn }

// String is the name of the phase, in fixed words.
func (p Phase) String() string {
	switch p {
	case PhaseFirst:
		return "first"
	case PhaseClosedOnly:
		return "closed-only"
	case PhaseOpen:
		return "open"
	case PhaseAdopted:
		return "adopted"
	case PhaseChanged:
		return "adopted-and-changed"
	case PhaseAdoptedClosed:
		return "adopted-and-closed"
	case PhaseBorn:
		return "born"
	case PhaseOtherKind:
		return "other-kind"
	}
	return "unknown"
}

// FilesStand says what stands under roots/ or trust/ of a bundle that no record lists: the path of the first file or entry, and "" when nothing
// does. It is asked of a bundle with no completed apply, whose records list no file at all. An empty folder roots/<label>/ is not a file (a close
// can leave one), and a name that starts with the temporary prefix is not looked at: the history skips it too, and a stopped run may have left one.
// A folder that cannot be listed is an error.
func FilesStand(fsys fsx.FS) (string, error) {
	roots, err := listPlain(fsys, "roots")
	if err != nil {
		return "", err
	}
	for _, e := range roots {
		path := "roots/" + e.Name()
		if !e.IsDir() {
			return path, nil
		}
		inner, err := listPlain(fsys, path)
		if err != nil {
			return "", err
		}
		if len(inner) > 0 {
			return path + "/" + inner[0].Name(), nil
		}
	}
	sets, err := listPlain(fsys, "trust")
	if err != nil {
		return "", err
	}
	if len(sets) > 0 {
		return "trust/" + sets[0].Name(), nil
	}
	return "", nil
}

// UnlistedFile is [FilesStand] that passes over the files of stopped births of main keys: those that the closing records list, and left, which a
// closing record is about to list. Only a person who had no key before has such a birth in a bundle with no completed apply (record 0027), so for
// every other bundle it says what FilesStand says. A stopped birth can leave an empty folder of a trust set, and that is no file.
func (f *Facts) UnlistedFile(fsys fsx.FS, left ...files.FileRef) (string, error) {
	listed := f.listedWithClosed(map[string]bool{})
	for _, c := range f.Closed {
		if c.Birth {
			left = append(left, c.files...)
		}
	}
	for _, a := range left {
		listed[a.Path] = true
	}
	if len(listed) == 0 {
		return FilesStand(fsys)
	}
	var walk func(dir string, depth int) (string, error)
	walk = func(dir string, depth int) (string, error) {
		ents, err := listPlain(fsys, dir)
		if err != nil {
			return "", err
		}
		for _, e := range ents {
			p := dir + "/" + e.Name()
			switch {
			case e.IsDir() && depth < 2:
				if found, err := walk(p, depth+1); err != nil || found != "" {
					return found, err
				}
			case !e.Type().IsRegular() || !listed[p]:
				return p, nil
			}
		}
		return "", nil
	}
	for _, dir := range []string{"roots", "trust"} {
		if found, err := walk(dir, 0); err != nil || found != "" {
			return found, err
		}
	}
	return "", nil
}

// listPlain lists a folder of the bundle without the names that start with the temporary prefix; a folder that does not exist has none.
func listPlain(fsys fsx.FS, path string) ([]fs.DirEntry, error) {
	ents, err := fsx.ReadDir(fsys, path)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	default:
		return nil, fmt.Errorf("the folder %s/ cannot be listed: %w", path, err)
	}
	out := ents[:0:0]
	for _, e := range ents {
		if !fsx.HasTempPrefix(e.Name()) {
			out = append(out, e)
		}
	}
	return out, nil
}
