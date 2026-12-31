package ceremony

import "time"

// RenewalFrom is the day from which apply renews what ends at end (record 0007, rule 18). status and the calendar file
// ask it here, so that the day is computed in one way.
func RenewalFrom(end time.Time) time.Time { return mustMonths(end, -renewalDueMonths) }
