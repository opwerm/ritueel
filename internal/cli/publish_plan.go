//go:build !offline

package cli

import (
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/publish"
)

// The end of keys publish --find-older with answers: what ritueel can do for the plan, with the command that does it. This
// process has talked to servers, so it signs nothing itself (record 0021, rule 1).

// planWay is what ritueel can do for one part of a plan: a command, or the words why there is none.
type planWay struct {
	command, words string
}

// planWays are the ways of one plan: one for each main key with keys to end, in the order of the plan, and one for each stolen
// main key, in the order of Plan.Stolen.
type planWays struct {
	end, stolen []planWay
}

// built reports whether every part of the plan has a command.
func (w planWays) built(p publish.Plan) bool {
	none := func(w planWay) bool { return w.command == "" }
	return len(p.Add) == 0 && !slices.ContainsFunc(w.end, none) && !slices.ContainsFunc(w.stolen, none)
}

func (p *publishing) waysOf(plan publish.Plan) planWays {
	ways := planWays{stolen: p.stolenWays(plan.Stolen)}
	var mains []*publish.Key
	for _, e := range plan.End {
		if !slices.Contains(mains, e.Main) {
			mains = append(mains, e.Main)
			ways.end = append(ways.end, p.endWay(plan, e.Main))
		}
	}
	return ways
}

// endWay is the command that ends the keys of one main key, because one run signs with one main key. A key that the own copy
// lacks is not in it: revoke ends only what the bundle holds.
func (p *publishing) endWay(plan publish.Plan, main *publish.Key) planWay {
	i := slices.IndexFunc(p.state.MainKeys, func(m personalstate.MainKey) bool { return m.Label == main.Label })
	role := p.state.MainKeys[i].Role
	if !p.state.SeveralKeys() || role != personalstate.RolePublished && role != personalstate.RoleAdopted {
		return planWay{words: fmt.Sprintf("Ending a day-to-day key of the main key %s is not built yet: it needs a published key that was born on a card.", main.Label)}
	}
	var b strings.Builder
	b.WriteString("ritueel revoke")
	any := false
	for _, e := range plan.End {
		if e.Main != main || slices.ContainsFunc(plan.Add, func(f publish.Found) bool { return f.Fingerprint == e.Fingerprint }) {
			continue
		}
		flag := flagUnused
		if e.Reason == openpgp.Compromised {
			flag = flagLost
		}
		fmt.Fprintf(&b, " --%s %s", flag, e.Fingerprint)
		any = true
	}
	switch {
	case !any:
		return planWay{words: "A key that your own copy lacks can be ended only after it is in your copy."}
	case role == personalstate.RoleAdopted:
		b.WriteString(" --" + flagKeyDir + " DIR")
	}
	return planWay{command: b.String()}
}

// stolenWays says for each main key that somebody else can use what ritueel can do about it today: the revocation that was
// made at the birth of a key that was born on a root card (record 0007, rule 11). For a key that the person brought along
// there is no command (record 0021, rule 14).
func (p *publishing) stolenWays(stolen []*publish.Key) []planWay {
	out := make([]planWay, 0, len(stolen))
	for _, k := range stolen {
		way := planWay{words: "Ending this main key is not built yet."}
		for _, m := range p.state.MainKeys {
			switch {
			case m.Label != k.Label || p.state.ForSoftware:
			case m.Role == personalstate.RoleAdopted:
				way.words = "Ending a main key that you brought along is not built yet. Its revocation was made when ritueel took the key in, and is in the key directory. " +
					"What is missing is the command that puts it into your public key."
			case m.CardSerial != "":
				way = planWay{command: "ritueel revoke " + m.Label + " --reason compromised --material FILE", words: "It ends the main key with the revocation file made at its birth."}
			}
		}
		out = append(out, way)
	}
	return out
}

// plan is the one plan from the answers (record 0021, rules 11 to 13), with the next command of each part.
func (w publishWords) plan(p publish.Plan, ways planWays) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "  "+format+"\n", args...) }
	b.WriteString("The plan. This command signs nothing, and has ended and added no key.\n")
	lostCard := false
	for _, e := range p.End {
		why := "you do not use it any more (superseded)"
		if e.Reason == openpgp.Compromised {
			why = "it is lost or stolen (compromised)"
			lostCard = lostCard || w.cards[e.Fingerprint] != ""
		}
		line("End %s: %s.", w.withFingerprint(e.Fingerprint), why)
	}
	for _, f := range p.Add {
		line("Add to your public key: %s. You say that you made it.", w.withFingerprint(f.Fingerprint))
	}
	for _, k := range p.Stolen {
		line("Somebody else can use your main key %s. All its keys end with it.", k.Label)
	}
	for _, f := range p.Open {
		line("No answer yet about %s. It stays as it is.", w.withFingerprint(f.Fingerprint))
	}
	b.WriteString(w.nextCommands(p, ways, lostCard))
	return b.String()
}

// nextCommands are the commands that carry out the plan, and what has none.
func (w publishWords) nextCommands(p publish.Plan, ways planWays, lostCard bool) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "  "+format+"\n", args...) }
	commands := 0
	for _, way := range slices.Concat(ways.end, ways.stolen) {
		if way.command == "" {
			continue
		}
		if commands++; commands == 1 {
			b.WriteString("Next:\n")
		}
		line("%s", way.command)
		if way.words != "" {
			line("  %s", way.words)
		}
	}
	if commands > 1 {
		line("Run them one after the other: one run signs with one main key.")
	}
	if commands > 0 {
		line("It shows its plan and asks for one yes. It talks to no server. Then ritueel keys publish sends the new public key.")
	}
	if lostCard && commands > 0 {
		line("Is the whole card lost? Then ritueel revoke --card CARD --reason compromised ends all its keys to sign and to sign in.")
	}
	for _, way := range slices.Concat(ways.end, ways.stolen) {
		if way.command == "" {
			line("%s", way.words)
		}
	}
	if len(p.Add) > 0 {
		line("Adding a key to your public key is not built yet.")
	}
	return b.String()
}
