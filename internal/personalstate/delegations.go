package personalstate

import (
	"bytes"
	"fmt"
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/wanted"
)

// BoundFor says that a completed ceremony bound a subkey for a delegation.
type BoundFor struct {
	// Delegation is the name of the delegation.
	Delegation string
	// Card is true when the delegation named a card, and CardSerial is its serial number, "" when the copy of the card
	// file cannot be read.
	Card       bool
	CardSerial string
}

// BornKeys reads the public keys that the completed ceremonies of the chain made, by their digests: the lines of each
// birth journal that a completed record names. A key that no such journal holds was not made by a ceremony of this
// bundle, whatever the wanted files say.
func BornKeys(fsys fsx.FS, chain []history.CeremonyInfo) (map[string]bool, error) {
	out := map[string]bool{}
	for _, c := range chain {
		rec, err := readChainRecord(fsys, c)
		if err != nil {
			return nil, err
		}
		if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted || rec.BirthsSHA256 == "" {
			continue
		}
		data, err := fsx.ReadFile(fsys, "history/"+c.Folder+"/"+files.BirthsFile)
		if err != nil || files.Digest(data) != rec.BirthsSHA256 {
			return nil, fault(StageFiles, err, "a journal of births is not the one that its record names")
		}
		for _, raw := range bytes.Split(data, []byte("\n")) {
			if len(raw) == 0 {
				continue
			}
			l, err := files.ReadBirthLine(raw)
			if err != nil {
				return nil, fault(StageFiles, err, "a journal of births cannot be read")
			}
			if l.Purpose != files.PurposeHalfBornDeleted && l.PublicKeySHA256 != "" {
				out[l.PublicKeySHA256] = true
			}
		}
	}
	return out, nil
}

// BoundDelegations reads, from the completed records of the chain, which subkey was bound for which delegation, by the
// fingerprint of the subkey. It reads what the judge of a renewal reads (package history, noteBound), so that no
// renewal is planned that the judge would refuse.
func BoundDelegations(fsys fsx.FS, chain []history.CeremonyInfo) (map[string][]BoundFor, error) {
	out := map[string][]BoundFor{}
	for _, c := range chain {
		rec, err := readChainRecord(fsys, c)
		if err != nil {
			return nil, err
		}
		if rec.Command != files.CommandApply || rec.Outcome != files.OutcomeCompleted {
			continue
		}
		for _, r := range rec.Requests {
			b := BoundFor{Delegation: r.DelegationName()}
			if r.Policy != nil && r.Policy.Delegation.Card != "" {
				b.Card = true
				card := r.Policy.Delegation.Card
				path := wanted.CardsDir + "/" + card + ".yaml"
				if i := slices.IndexFunc(rec.Wanted, func(f files.FileRef) bool { return f.Path == path }); i >= 0 {
					data, err := fsx.ReadFile(fsys, "history/"+c.Folder+"/"+files.WantedDir+"/"+path)
					if err != nil {
						return nil, fmt.Errorf("the copy of a card file in the ceremony record cannot be read, and nothing was written: %w", err)
					}
					if files.Digest(data) == rec.Wanted[i].SHA256 {
						if parsed, perr := wanted.ParseCard(card, data); perr == nil {
							b.CardSerial = parsed.SerialKey()
						}
					}
				}
			}
			out[r.Key] = append(out[r.Key], b)
		}
	}
	return out, nil
}
