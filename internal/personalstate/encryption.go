package personalstate

import (
	"errors"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// EncryptionKey is an encryption key of the person, as a record lists its backup.
type EncryptionKey struct {
	// Fingerprint is the fingerprint of the subkey, as the name of the backup holds it.
	Fingerprint string
	// Path and SHA256 are the backup.
	Path, SHA256 string
	// Generation, Created and Ends are those of the plan of the ceremony that made the key.
	Generation    int64
	Created, Ends string
	// Ceremony is the folder of the ceremony whose plan says so: the completed one, or the stopped one.
	Ceremony string
}

// Encryption are the encryption keys that the history holds.
type Encryption struct {
	// Current is the key of the newest completed make, nil when none was completed.
	Current *EncryptionKey
	// Replaced are the keys of the earlier completed makes, oldest first.
	Replaced []*EncryptionKey
	// Candidates are the backups that only closing records list since the newest completed make, oldest first, each
	// once: a later make may finish one of them.
	Candidates []*EncryptionKey
	// Held is the number of backups that count towards [MaxEncryptionKeys]: every one that was listed once, a candidate that no later make
	// finished included.
	Held int
}

// CardLoaded says what a card was last loaded with, since its newest set-up.
type CardLoaded struct {
	// Key names the encryption key and its backup, and the generation that the key was made for.
	Key files.LoadKey
	// SetupGeneration is the generation of the set-up of the card that the load was made on.
	SetupGeneration int64
	// Touch is the touch setting of the decryption key: on or cached.
	Touch string
	// Ceremony is the folder of the load.
	Ceremony string
}

// LoadedOf returns what the card with the name and the serial was last loaded with, and false when it was not
// loaded since its newest set-up.
func (f *Facts) LoadedOf(name, serial string) (CardLoaded, bool) {
	l, ok := f.Loads[cardIDOf(name, serial)]
	return l, ok
}

// MaxEncryptionKeys is the most backups of encryption keys that [ReadFacts] takes, completed and candidates together,
// and MaxCardLoads the most completed loads.
const (
	MaxEncryptionKeys = 64
	MaxCardLoads      = 64
)

// ErrTooManyEncryptionKeys and ErrTooManyCardLoads wrap [ErrTooManyApplies]: a reader of that cause takes each as a
// history that is too long.
var (
	ErrTooManyEncryptionKeys = fmt.Errorf("%w: it holds too many encryption keys", ErrTooManyApplies)
	ErrTooManyCardLoads      = fmt.Errorf("%w: it holds too many loads of cards", ErrTooManyApplies)
)

// The faults of the encryption keys of a history. Each is the cause of an [*Error] of the stage [StageFiles].
var (
	// ErrKeyGenerationDown marks a make with a lower generation than an earlier one.
	ErrKeyGenerationDown = errors.New("an encryption key has a lower generation than an earlier one")
	// ErrBackupNotNew marks a completed make that finishes nothing and lists a backup that an earlier record lists.
	ErrBackupNotNew = errors.New("a make of an encryption key that finishes nothing lists a backup that an earlier record lists")
	// ErrBackupNoCandidate marks a completed make that finishes a backup that no stopped make of that generation left.
	ErrBackupNoCandidate = errors.New("a make of an encryption key finishes a backup that no stopped make of that generation left")
	// ErrLoadNotABackup marks a load that names a key that no completed make before it left as the load names it.
	ErrLoadNotABackup = errors.New("a load of an encryption key names a key that no completed make before it left")
)

const encryptionWords = "the files of an encryption key are not what its record says"

// keyWalk takes the makes and the loads of the chain in their order.
type keyWalk struct {
	keys Encryption
	// count is the number of backups that are held, and generation the highest one seen.
	count      int
	generation int64
	// made are the keys of the completed makes by their backup, and waiting the candidates by theirs.
	made, waiting map[files.FileRef]*EncryptionKey
	// listed are the paths that any record listed.
	listed map[string]bool
}

func newKeyWalk() *keyWalk {
	return &keyWalk{
		made: map[files.FileRef]*EncryptionKey{}, waiting: map[files.FileRef]*EncryptionKey{}, listed: map[string]bool{},
	}
}

// key holds the backup and the plan of the make in folder to each other and to the earlier makes.
func (w *keyWalk) key(f files.FileRef, plan *files.Plan, folder string) (*EncryptionKey, error) {
	fingerprint, _, ok := files.ParseEncryptionKeyPath(f.Path)
	k := plan.EncryptionKey
	if !ok || k == nil || !files.EncryptionKeyFits(f) {
		return nil, fault(StageFiles, nil, "%s", encryptionWords)
	}
	if k.Generation < w.generation {
		return nil, fault(StageFiles, ErrKeyGenerationDown, "%s", ErrKeyGenerationDown)
	}
	w.generation = k.Generation
	return &EncryptionKey{
		Fingerprint: fingerprint, Path: f.Path, SHA256: f.SHA256,
		Generation: k.Generation, Created: k.Created, Ends: k.Ends, Ceremony: folder,
	}, nil
}

func (w *keyWalk) add() error {
	if w.count++; w.count > MaxEncryptionKeys {
		return fmt.Errorf("%w: at most %d are read", ErrTooManyEncryptionKeys, MaxEncryptionKeys)
	}
	return nil
}

// backupsOf are the artifacts of the record under sealed/encryption/, and rest the others.
func backupsOf(artifacts []files.FileRef) (backups, rest []files.FileRef) {
	for _, a := range artifacts {
		if strings.HasPrefix(a.Path, files.SealedEncryptionDir+"/") {
			backups = append(backups, a)
		} else {
			rest = append(rest, a)
		}
	}
	return backups, rest
}

// completed takes the record of a completed make: its key is the current one, and no candidate stands. The backup is
// new, or it is the candidate that the plan finishes.
func (w *keyWalk) completed(fsys fsx.FS, folder string, rec *files.Record) error {
	backups, _ := backupsOf(rec.Artifacts)
	if len(backups) != 1 {
		return fault(StageFiles, nil, "%s", encryptionWords)
	}
	plan, err := planAt(fsys, folder, rec.PlanSHA256, encryptionWords)
	if err != nil {
		return err
	}
	file := backups[0]
	k, err := w.key(file, plan, folder)
	if err != nil {
		return err
	}
	if finishes := plan.EncryptionKey.Finishes; finishes == nil {
		if w.listed[file.Path] {
			return fault(StageFiles, ErrBackupNotNew, "%s", ErrBackupNotNew)
		}
	} else if c := w.waiting[file]; *finishes != file || c == nil || c.Generation != k.Generation {
		return fault(StageFiles, ErrBackupNoCandidate, "%s", ErrBackupNoCandidate)
	}
	// A candidate that is finished was counted when it was listed.
	if w.waiting[file] == nil {
		if err := w.add(); err != nil {
			return err
		}
	}
	w.made[file], w.listed[file.Path] = k, true
	clear(w.waiting)
	if w.keys.Current != nil {
		w.keys.Replaced = append(w.keys.Replaced, w.keys.Current)
	}
	w.keys.Current, w.keys.Candidates = k, nil
	return nil
}

// closed takes a closing record: a backup that it lists and no completed make listed is a candidate.
func (w *keyWalk) closed(fsys fsx.FS, rec *files.Record) error {
	backups, _ := backupsOf(rec.Artifacts)
	for _, a := range backups {
		if w.made[a] != nil {
			continue
		}
		plan, err := closedPlanOf(fsys, rec, encryptionWords)
		if err != nil {
			return err
		}
		k, err := w.key(a, plan, rec.Closes.Ceremony)
		if err != nil {
			return err
		}
		w.listed[a.Path] = true
		if w.waiting[a] != nil {
			continue // a candidate that is listed again
		}
		if err := w.add(); err != nil {
			return err
		}
		w.waiting[a] = k
		w.keys.Candidates = append(w.keys.Candidates, k)
	}
	return nil
}

// load returns the member card_load of the completed load in folder, each key of it held to the completed make that
// lists its backup.
func (w *keyWalk) load(fsys fsx.FS, folder string, rec *files.Record) (*files.CardLoad, error) {
	name, ok := rec.LoadCard()
	if !ok {
		return nil, fault(StageFiles, nil, "%s", encryptionWords)
	}
	plan, err := planAt(fsys, folder, rec.PlanSHA256, encryptionWords)
	if err != nil {
		return nil, err
	}
	l := plan.CardLoad
	if l == nil || l.Card != name {
		return nil, fault(StageFiles, nil, "%s", encryptionWords)
	}
	keys := []files.LoadKey{l.Key}
	if l.Replaces != nil {
		keys = append(keys, *l.Replaces)
	}
	for _, key := range keys {
		// The reader of the plan holds the fingerprint to the name of the backup.
		if m := w.made[key.Sealed]; m == nil || m.Generation != key.Generation {
			return nil, fault(StageFiles, ErrLoadNotABackup, "%s", ErrLoadNotABackup)
		}
	}
	return l, nil
}
