package history

import (
	"slices"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// noteRenewal finds a completed renewal. Its format is read, and nothing in this package judges what a renewal signed: a
// report without a finding would call such a bundle clean although one of its ceremonies was never judged.
func (ck *checker) noteRenewal(folder string, rec *files.Record) {
	changes, err := rec.Changes()
	if err == nil && slices.ContainsFunc(changes, func(c files.AppliedChange) bool { return c.Change == files.ChangeRenew }) {
		ck.col.add(RecordInvalid, "history/"+folder+"/"+files.RecordFile, "it is the record of a renewal, which this version does not judge")
	}
}
