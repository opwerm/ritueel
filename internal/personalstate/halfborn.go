package personalstate

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// HalfBornSlot is a slot of a root card that may hold a key of a closed birth of main keys.
type HalfBornSlot struct {
	Serial, Slot, Card string
	// Ceremony is the closed birth that may have left the key, and Label the label that the key had there.
	Ceremony, Label string
	// PublicKeySHA256 is the digest of the public key in the journal of that birth, "" when the key was not read.
	PublicKeySHA256 string
	// NoEvidence is true when nothing shows that a key was ever in the slot: see [CompanyHalfBorn]. It is false for a
	// slot of a birth of main keys.
	NoEvidence bool
}

// halfBornAfter is the list of slots after one more closed birth, read from its plan and its journal of births. A
// birth deletes before it makes a key, and writes a line for each delete. So a key that was made replaces what was in
// the slot. A delete leaves only a key that was not read. A birth with no line for a slot that was in the list
// changed nothing that is known. A line that does not read is not counted, as close does not count it. The journal is
// held to what the closing record says of it, when the record says anything.
func halfBornAfter(fsys fsx.FS, closes *files.Closes, birth *files.MainKeyBirthPlan, list []HalfBornSlot) ([]HalfBornSlot, error) {
	journal, err := closedBirthLines(fsys, closes)
	if err != nil {
		return nil, err
	}
	for _, k := range birth.Keys {
		list = mergeHalfBorn(list, journal, HalfBornSlot{Serial: k.Serial, Slot: k.Slot, Card: k.Card, Ceremony: closes.Ceremony, Label: k.Label})
	}
	return list, nil
}

// closedJournal is what the journal of births of a closed birth says by place: the keys that were made and the slots
// that were emptied. written is true when the file holds anything, a line that was cut too.
type closedJournal struct {
	made    map[string]string
	deleted map[string]bool
	written bool
}

// mergeHalfBorn takes into the list the slot of one key of a closed birth, now, by the rule of [halfBornAfter].
func mergeHalfBorn(list []HalfBornSlot, journal closedJournal, now HalfBornSlot) []HalfBornSlot {
	place := now.Serial + "/" + now.Slot
	at := slices.IndexFunc(list, func(h HalfBornSlot) bool { return h.Serial == now.Serial && h.Slot == now.Slot })
	now.PublicKeySHA256 = journal.made[place]
	switch {
	case at < 0:
		list = append(list, now)
	case journal.made[place] != "" || journal.deleted[place] || list[at].NoEvidence && !now.NoEvidence:
		list[at] = now
	}
	return list
}

// closedBirthLines reads the journal of births of a closed birth, held to what its closing record says of it.
func closedBirthLines(fsys fsx.FS, closes *files.Closes) (closedJournal, error) {
	none := closedJournal{}
	ceremony := closes.Ceremony
	path := "history/" + ceremony + "/" + files.BirthsFile
	lines, partial, err := fsx.ReadJournal(fsys, path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return none, fault(StageFiles, err, "the journal of births of the closed attempt history/%s cannot be read", ceremony)
	}
	if want := closes.BirthsSHA256; want != "" {
		found := files.JournalAbsent
		data, err := fsx.ReadFile(fsys, path)
		switch {
		case err == nil:
			found = files.Digest(data)
		case !errors.Is(err, fs.ErrNotExist):
			return none, fault(StageFiles, err, "the journal of births of the closed attempt history/%s cannot be read", ceremony)
		}
		if found != want {
			return none, fault(StageFiles, nil, "%s is not as its closing record says it was at the close", path)
		}
	}
	out := closedJournal{made: map[string]string{}, deleted: map[string]bool{}, written: len(lines) > 0 || len(partial) > 0}
	for _, raw := range lines {
		l, err := files.ReadBirthLine(raw)
		switch {
		case err != nil:
		case l.Purpose == files.PurposeHalfBornDeleted:
			out.deleted[l.Place] = true
		// the line of the proof of a key names the place and the digest of its line, so it adds nothing
		default:
			out.made[l.Place] = l.PublicKeySHA256
		}
	}
	return out, nil
}

// settleBirth takes out of the list the slots of the keys that a completed birth made: it deleted what was there, and
// made a key in each. A key in another slot, or on another card, stays. A closed birth with no slot left in the list
// is settled.
func (f *Facts) settleBirth(fsys fsx.FS, rec *files.Record) error {
	for _, a := range rec.Artifacts {
		if _, ok := rootLabel(a.Path); !ok || len(f.HalfBorn) == 0 {
			continue
		}
		const words = "the root file of a main key is not the one that a record lists"
		b, err := fsx.ReadFile(fsys, a.Path)
		if err != nil {
			return fileFault("the root file of a main key", err)
		}
		r, err := files.ReadRootJSON(b)
		if err != nil || files.Digest(b) != a.SHA256 {
			return fault(StageFiles, err, words)
		}
		for _, p := range files.BornAttestationPaths(r) {
			f.HalfBorn = slices.DeleteFunc(f.HalfBorn, func(h HalfBornSlot) bool {
				return h.Serial == r.StoreRef.Serial && strings.HasSuffix(p, "/slot-"+h.Slot+".pem")
			})
		}
	}
	for i, c := range f.Closed {
		if c.Birth && !slices.ContainsFunc(f.HalfBorn, func(h HalfBornSlot) bool { return h.Ceremony == c.Ceremony }) {
			f.Closed[i].Settled = true
		}
	}
	return nil
}

// NamedKeys are the public keys that the completed ceremonies of a checked history name, of every card and of none:
// keys holds each public key of a certificate that a record lists, as DER SubjectPublicKeyInfo, and is never nil.
// digests holds the SHA-256 of those, and of each key in the journal of births of a ceremony that was not closed.
func NamedKeys(fsys fsx.FS, hs *history.State) (keys [][]byte, digests map[string]bool, err error) {
	keys, digests = [][]byte{}, map[string]bool{}
	add := func(spki []byte) {
		sum := sha256.Sum256(spki)
		digests[hex.EncodeToString(sum[:])] = true
		if !slices.ContainsFunc(keys, func(k []byte) bool { return bytes.Equal(k, spki) }) {
			keys = append(keys, spki)
		}
	}
	for _, c := range hs.Chain {
		if c.Command == files.CommandClose {
			continue
		}
		rec, err := readChainRecord(fsys, c)
		if err != nil {
			return nil, nil, err
		}
		for _, a := range rec.Artifacts {
			if !strings.HasSuffix(a.Path, ".pem") {
				continue
			}
			data, err := fsx.ReadFile(fsys, a.Path)
			if err != nil {
				return nil, nil, fault(StageFiles, err, "a certificate that a record lists cannot be read")
			}
			for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
				if block.Type != "CERTIFICATE" {
					continue
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return nil, nil, fault(StageFiles, err, "a certificate that a record lists does not read")
				}
				add(cert.RawSubjectPublicKeyInfo)
			}
		}
		if rec.BirthsSHA256 == "" {
			continue
		}
		path := "history/" + c.Folder + "/" + files.BirthsFile
		data, err := fsx.ReadFile(fsys, path)
		if err != nil || files.Digest(data) != rec.BirthsSHA256 {
			return nil, nil, fault(StageFiles, err, "a journal of births is not the one that its record names")
		}
		for _, raw := range bytes.Split(data, []byte("\n")) {
			if l, err := files.ReadBirthLine(raw); err == nil && l.Purpose != files.PurposeHalfBornDeleted && l.PublicKeySHA256 != "" {
				digests[l.PublicKeySHA256] = true
			}
		}
	}
	return keys, digests, nil
}
