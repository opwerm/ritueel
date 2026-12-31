package ceremony

import (
	"context"
	"fmt"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// askRevoke asks for the yes to a revocation in the window (record 0018, rules 7 and 8). A revocation cannot be taken back,
// so the person types the name also where this run signs nothing. material is the file that the revocation is made with: its
// digest stands for the plan, which a revocation does not have. It returns the word of the record.
func askRevoke(ctx context.Context, fsys fsx.FS, out *Console, w Window, material []byte, signatures int, cards []WindowCard) (string, error) {
	data, err := fsx.ReadFile(fsys, wanted.SettingsPath)
	if err != nil {
		return "", fmt.Errorf("the settings of the bundle cannot be read, and nothing was written: %w", err)
	}
	settings, err := wanted.ParseSettings(wanted.SettingsPath, data)
	if err != nil {
		return "", fmt.Errorf("a wanted file is refused, and nothing was written: %w", err)
	}
	q := WindowQuestion{
		Name: settings.Name, Email: settings.ReleaseAddress, Words: out.linesFrom(0),
		Signatures: signatures, Cards: cards, Digest: files.Digest(material),
	}
	if p := settings.Person; p != nil {
		q.Name, q.Email = p.Name, p.Address
	}
	return askInWindow(ctx, fsys, out, w, q, nil)
}
