package cardview

import (
	"slices"

	"ritueel.id/ritueel/internal/wanted"
)

// KeptBy says what the folders know of the card with the serial number: kept is true when a folder has a card file or a key
// on it, known is true when the list and every folder were read, and owners are those of the folders that have it.
func KeptBy(in Input, serial string) (kept, known bool, owners []string) {
	key := wanted.SerialKey(serial)
	known = in.ListRead
	for _, f := range in.Folders {
		known = known && f.Readable
		has := slices.ContainsFunc(f.Cards, func(c CardRecord) bool { return wanted.SerialKey(c.Serial) == key })
		has = has || slices.ContainsFunc(f.Keys, func(k Key) bool {
			return slices.ContainsFunc(k.Homes, func(h Home) bool { return wanted.SerialKey(h.Serial) == key })
		})
		if has {
			kept = true
			owners = append(owners, f.Owner)
		}
	}
	return kept, known, owners
}
