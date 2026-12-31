package app

import (
	"context"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/status"
)

// dueServices says of a certificate root each certificate of a service that is due, each as a sentence after a space, and
// "" when none is or the folder cannot be judged. This window does not renew one: ritueel apply does.
func (j *renewJob) dueServices(f *Facts) (out string) {
	if !j.root {
		return ""
	}
	fsys, err := fsx.OpenFS(f.Dir)
	if err != nil {
		return ""
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	now := f.now()
	res, err := status.Run(context.Background(), fsys, now)
	if err != nil || res.Company == nil {
		return ""
	}
	for _, i := range res.Company.DueIntermediates(now) {
		ends := " ends on "
		if !i.End.After(now) {
			ends = " ended on "
		}
		out += " The certificate of " + jsonset.EscapeExact(i.Delegation) + ends + dayText(i.End) +
			". This window does not renew it: ritueel apply does, with a new request of the service."
	}
	return out
}
