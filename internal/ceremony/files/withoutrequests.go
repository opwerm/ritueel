package files

import (
	"slices"

	"ritueel.id/ritueel/internal/strictjson"
	"ritueel.id/ritueel/internal/wanted"
)

// memberWithoutRequests names the delegations of the intermediates that were due for a renewal, had no new request, and that
// the holder let a renewal of the company's root go on without (record 0007, rule 19). It is a member of version 2 of a plan
// and of a record.
const memberWithoutRequests = "without_requests"

// withoutRequests holds the member of a file, when it is there, to its one form: it stands only beside the renewal of a
// company's root, its names are delegations in their order, each once, and none is the one that the ceremony signs. applies
// are the changes of the file.
func (c checker) withoutRequests(data []byte, names []string, applies []any) error {
	root, err := strictjson.Parse(data, strictjson.DefaultMaxBytes)
	if err != nil {
		return err
	}
	if memberOf(root, memberWithoutRequests).Kind == 0 {
		return nil
	}
	bad := func(why string) error { return formatError(c.what, memberWithoutRequests, "%s", why) }
	signed := ""
	if len(applies) != 0 {
		signed, _, _ = signedDelegation(applies)
	}
	renewsList := slices.ContainsFunc(applies, func(e any) bool {
		m, ok := e.(map[string]any)
		return ok && m["change"] == ChangeRenew && m["object"] == RenewRootList
	})
	switch {
	case !renewsList:
		return bad("is only in the plan and the record of a renewal of a company's root")
	case len(names) == 0:
		return bad("is a list of names, or absent")
	}
	for i, name := range names {
		switch {
		case wanted.ValidName(name) != nil:
			return bad("holds a name that no delegation can have")
		case i > 0 && names[i-1] >= name:
			return bad("is in the order of the names, each once")
		case name == signed:
			return bad("names the delegation that the ceremony signs")
		}
	}
	return nil
}
