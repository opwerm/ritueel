package app

import "time"

// What "renew for a year" says and does of its own for the GPG key of a software project: the goal is that of goal_renew.go,
// the words differ, and the new keyring file is saved in place of a publication.

// softwareLead says the new end dates of a software key, and keeps the first of them. standby is true when the card of the
// standby extends its key in a visit.
func (j *renewJob) softwareLead(e ends) string {
	switch {
	case j.standby:
		j.until = dayText(e.main)
		return "After this your standby key is valid until " + j.until + "."
	case e.below.IsZero() && e.main.IsZero(): // the main keys alone: the standby is confirmed again
		j.until = dayText(e.standby)
		return "After this your standby key is confirmed until " + j.until + "."
	case e.below.IsZero():
		j.until = dayText(e.main)
		return "After this your main key is valid until " + j.until + "."
	}
	j.until = dayText(e.below)
	lead := "After this your signing keys are valid until " + j.until + "."
	if !e.main.IsZero() {
		lead += " Your main key is extended too, until " + dayText(e.main) + "."
	}
	return lead
}

// softwareRows are the parts of the plan.
func (j *renewJob) softwareRows() []ChangeRow {
	return []ChangeRow{
		{Title: "New dates", Does: "ritueel gives your keys a new last day. You need " + j.signer + " and its PIN. " + touchesText(j.touches) + "."},
		{Title: "Keyring file", Does: "Save the new file, and publish it yourself in place of the old one."},
		{Title: "Put " + j.signer + " back", Does: "In its place."},
	}
}

// softwareFrom is the first day on which a renewal of a software key is due: that of its signing keys, or of its main key while
// it has none.
func softwareFrom(f *Facts) time.Time {
	end := f.DayEnd
	if end.IsZero() {
		end = f.Software.End
	}
	return end.AddDate(0, -renewFromMonths, 0)
}
