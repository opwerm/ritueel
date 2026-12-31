package personalstate

import (
	"bytes"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
)

// KnownRootCard is what a history says of one root card: where its PUK is sealed, and the keys that were made on it.
type KnownRootCard struct {
	// RootCardSealed are the sealed files. A company's birth seals the secrets of its cards again, and Current is then
	// that newer file, with the Generation 0: the plan of a birth does not name it.
	RootCardSealed
	// Keys are the keys that completed ceremonies made on the card since its newest adoption: the SHA-256 of the public
	// key, as DER SubjectPublicKeyInfo in lower-case hexadecimal, by the slot. A key of a stopped or closed birth is not
	// in it, and neither is a key of another bundle.
	Keys map[string]string
}

const companyBirthWords = "the files of the birth of a company's root are not what its record says"

// ReadKnownRootCard reads what a history that was judged clean says of the root card with the serial number. Current is nil
// when no completed ceremony of this bundle sealed the secrets of the card.
func ReadKnownRootCard(fsys fsx.FS, hs *history.State, serial string) (KnownRootCard, error) {
	sealed, err := ReadRootCards(fsys, hs)
	if err != nil {
		return KnownRootCard{}, err
	}
	out := KnownRootCard{RootCardSealed: sealed[serial], Keys: map[string]string{}}
	for _, c := range hs.Chain {
		if c.Command != files.CommandApply || c.Outcome != files.OutcomeCompleted {
			continue
		}
		rec, err := readChainRecord(fsys, c)
		if err != nil {
			return KnownRootCard{}, err
		}
		if a := rec.CardAdoption; a != nil {
			if a.Serial == serial {
				// The card may have been reset before it was adopted again, so the keys from before say nothing of it.
				out.Current, out.Keys = sealed[serial].Current, map[string]string{}
			}
			continue
		}
		if rec.BirthsSHA256 == "" {
			continue
		}
		if err := out.born(fsys, c.Folder, rec, serial); err != nil {
			return KnownRootCard{}, err
		}
		plan, err := planAt(fsys, c.Folder, rec.PlanSHA256, companyBirthWords)
		if err != nil {
			return KnownRootCard{}, err
		}
		if plan.CompanyBirth == nil {
			continue
		}
		for _, k := range plan.CompanyBirth.Keys {
			if k.Serial != serial {
				continue
			}
			for _, f := range rec.Artifacts {
				if files.SealedCardFits(f, k.Card) {
					out.Current = &SealedRootCard{Card: k.Card, Row: k.Row, File: f, Ceremony: c.Folder}
				}
			}
		}
	}
	return out, nil
}

// born takes the keys that the journal of births of a completed ceremony names on the card.
func (k *KnownRootCard) born(fsys fsx.FS, folder string, rec *files.Record, serial string) error {
	data, err := fsx.ReadFile(fsys, "history/"+folder+"/"+files.BirthsFile)
	if err != nil || files.Digest(data) != rec.BirthsSHA256 {
		return fault(StageFiles, err, "a journal of births is not the one that its record names")
	}
	for _, raw := range bytes.Split(data, []byte("\n")) {
		l, err := files.ReadBirthLine(raw)
		if err != nil || l.Store != files.StorePIV || l.Purpose == files.PurposeHalfBornDeleted {
			continue
		}
		if slot, ok := strings.CutPrefix(l.Place, serial+"/"); ok {
			k.Keys[slot] = l.PublicKeySHA256
		}
	}
	return nil
}
