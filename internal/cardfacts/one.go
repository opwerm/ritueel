package cardfacts

import (
	"context"

	"ritueel.id/ritueel/internal/cardview"
)

// ReadFolder reads one bundle folder as [Read] reads each one. names are the names that the list gives the cards, by
// serial number. open is true when a ceremony of the folder stopped and is not closed. A folder that cannot be read is
// given as one that is not readable.
func ReadFolder(ctx context.Context, owner, dir string, names map[string]string) (folder cardview.Folder, open bool) {
	b := readBundle(ctx, owner, dir, names)
	return b.out, len(b.stops) > 0
}
