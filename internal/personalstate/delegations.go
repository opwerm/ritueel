package personalstate

import (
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
