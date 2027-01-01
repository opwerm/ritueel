package ceremony

import (
	"time"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is the end of a published key whose place a new pair of main keys took (record 0035). Its revocations were made at
// its birth, so revoke takes the file of --material and asks no card. As superseded it ends under the conditions of the
// adopted key, see [judgeEndDay]. As compromised it ends on any day.

// entryBack says where the entry of the key a comes from, when the root file may not list it any more.
func entryBack(a *personalstate.MainKey) string {
	if a.Role == personalstate.RoleAdopted {
		return ""
	}
	return " (put its entry back as it was, beside that of the key that names it in replaces, if you took it out)"
}

// sayDay says the day of the end as superseded, before the confirmation.
func (p *revocation) sayDay(out *Console) {
	if p.day == nil {
		return
	}
	out.Err("the day of key %s: %s", p.key.Label, p.day.recorded)
	if p.day.on != "" {
		out.Err("  the root file gives another day in its place, retire_on: %s, with the reason: %s", p.day.on, jsonset.Escape(p.day.reason))
	}
}

// describeReplaced says what is left after the end of the key that a new pair replaced.
func (p *revocation) describeReplaced(out *Console, now time.Time) {
	k, left := p.key, p.after
	out.Err("this is the published key of before; key %s took its place", left.Label)
	out.Err("THIS CANNOT BE TAKEN BACK: a revoked main key stays revoked for ever")
	p.sayDay(out)
	if left.Revoked {
		out.Err("WARNING: nothing is left to sign with. After this no main key of this bundle is valid, and nothing can be made under any of them.")
		return
	}
	out.Err("the published key stays key %s, fingerprint %s; no standby takes over", left.Label, left.Fingerprint)
	if ended(&left, now) {
		out.Err("WARNING: nothing is left to sign with now. Key %s, the published key, ended on %s. It is valid again only with a later end, which its own root card must sign.",
			left.Label, left.End.UTC().Format(time.DateOnly))
	}
	if missing := p.st.DueUnderPublished(now); missing != nil && len(missing.Capabilities) > 0 {
		out.Err("WARNING: key %s does not do all the work of key %s yet.", left.Label, k.Label)
		sayDue(out, missing)
	}
	out.Err("whoever trusts key %s through key %s only has to compare its fingerprint again", left.Label, k.Label)
}

// sayAfterReplaced says what the person does with the standby that stood behind the ended key k, and with the entry of k.
func sayAfterReplaced(out *Console, st *personalstate.State, k personalstate.MainKey) {
	for _, s := range st.LeftStandbys() {
		if s.VouchedBy == k.Label {
			out.Err("key %s stood behind key %s and is still valid. It has no work left: end it too with ritueel revoke %s --reason superseded --material FILE, on any day", s.Label, k.Label, s.Label)
		}
	}
	out.Err("an entry of key %s in the root file is not needed any more: take it out", k.Label)
}
