package appcmd

import (
	"context"
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/folderoff"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/owners"
)

// forgetHint is the error for a folder of an unfinished plan that cannot be read, with the command that takes the folder
// off the list. It is nil when that command would not: then errRead says what to run.
func forgetHint(ctx context.Context, store, practice *owners.Store, dir string) error {
	facts, err := folderoff.LookBoth(ctx, store, practice, dir)
	if err != nil || facts.State == folderoff.Read || facts.Refused != "" {
		return nil
	}
	ends := ""
	if facts.EndsPlan {
		ends = " and ends that plan"
	}
	// one word for a shell, also with spaces in it
	word := "'" + strings.ReplaceAll(jsonset.Escape(dir), "'", `'\''`) + "'"
	return fmt.Errorf("ritueel app cannot read the folder %s of the plan that you did not finish. If you cannot repair it, run: ritueel files forget %s  It takes the folder off your list%s",
		jsonset.Escape(dir), word, ends)
}
