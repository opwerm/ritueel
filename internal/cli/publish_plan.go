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
	// needsFile is true when the command needs the file with the found keys, which this run did not write.
	needsFile bool
}

// planWays are the ways of one plan: one for each main key with keys to add or to end, in the order of the plan, and one for
// each stolen main key, in the order of Plan.Stolen.
type planWays struct {
	change, stolen []planWay
}

// built reports whether ritueel can carry out every part of the plan.
func (w planWays) built() bool {
	return !slices.ContainsFunc(slices.Concat(w.change, w.stolen), func(w planWay) bool { return w.command == "" && !w.needsFile })
}

func (p *publishing) waysOf(plan publish.Plan) planWays {
	ways := planWays{stolen: p.stolenWays(plan.Stolen)}
	var mains []*publish.Key
	for _, f := range plan.Add {
		mains = append(mains, f.Main)
	}
	for _, e := range plan.End {
		mains = append(mains, e.Main)
	}
	for i, main := range mains {
		if slices.Index(mains, main) == i {
			ways.change = append(ways.change, p.changeWay(plan, main))
		}
	}
	return ways
}

// changeWay is the command that adds and ends the keys of one main key, because one run changes the keys of one main key.
func (p *publishing) changeWay(plan publish.Plan, main *publish.Key) planWay {
	var args strings.Builder
	what, adds, ends := "Ending", false, false
	for _, f := range plan.Add {
		if f.Main == main {
			fmt.Fprintf(&args, " --%s %s", flagMine, f.Fingerprint)
			what, adds = "Adding", true
		}
	}
	if adds {
		args.WriteString(" --" + flagFound + " " + pathWord(p.FlagString(flagSave)))
	}
	for _, e := range plan.End {
		if e.Main != main {
			continue
		}
		flag := flagUnused
		if e.Reason == openpgp.Compromised {
			flag = flagLost
		}
		fmt.Fprintf(&args, " --%s %s", flag, e.Fingerprint)
		ends = true
	}
	i := slices.IndexFunc(p.state.MainKeys, func(m personalstate.MainKey) bool { return m.Label == main.Label })
	role := p.state.MainKeys[i].Role
	switch {
	case !p.state.SeveralKeys() || role != personalstate.RolePublished && role != personalstate.RoleAdopted && role != personalstate.RoleReplaced:
		return planWay{words: fmt.Sprintf("%s a day-to-day key of the main key %s is not built yet: it needs a published key that was born on a card.", what, main.Label)}
	case adds && !p.FlagSet(flagSave):
		return planWay{needsFile: true, words: "To add a key, ritueel needs it in a file. Give the same command again with --save FILE, a new file outside the bundle folder. " +
			"It then shows the command that adds the key."}
	case ends && role == personalstate.RoleAdopted: // only a signature needs the key file
		args.WriteString(" --" + flagKeyDir + " DIR")
	}
	return planWay{command: "ritueel revoke" + args.String()}
}

// pathWord is a path as it stands in a command that a person copies: the path, or the word FILE when a shell would read
// something else in it.
func pathWord(path string) string {
	plain := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+", r)
	}
	if path == "" || path[0] == '-' || strings.ContainsFunc(path, func(r rune) bool { return !plain(r) }) {
		return "FILE"
	}
	return path
}

// stolenWays says for each main key that somebody else can use what ritueel can do about it today: the revocation that was
// made at the birth of a key that was born on a root card (record 0007, rule 11), or at the adoption of a key that the
// person brought along. When record 0021 was written the second had no command (rule 14).
func (p *publishing) stolenWays(stolen []*publish.Key) []planWay {
	out := make([]planWay, 0, len(stolen))
	for _, k := range stolen {
		way := planWay{words: "Ending this main key is not built yet."}
		for _, m := range p.state.MainKeys {
			switch {
			case m.Label != k.Label || p.state.ForSoftware:
			case m.Role == personalstate.RoleAdopted:
				way = planWay{command: "ritueel revoke " + m.Label + " --reason compromised --" + flagKeyDir + " DIR",
					words: "It ends the main key that you brought along. DIR is the key directory where ritueel put the key when it took it in: its revocation is there. The command asks for the passphrase."}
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
	b.WriteString(w.nextCommands(ways, lostCard))
	return b.String()
}

// nextCommands are the commands that carry out the plan, and what has none.
func (w publishWords) nextCommands(ways planWays, lostCard bool) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "  "+format+"\n", args...) }
	commands := 0
	for _, way := range slices.Concat(ways.change, ways.stolen) {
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
		line("Run them one after the other: one run changes the keys of one main key.")
	}
	if commands > 0 {
		then := "Then ritueel keys publish sends the new public key."
		if w.test {
			then = "This is a test key (TEST ONLY): it is never sent."
		}
		line("It shows its plan and asks for one yes. It talks to no server. %s", then)
	}
	if lostCard && commands > 0 {
		line("Is the whole card lost? Then ritueel revoke --card CARD --reason compromised ends all its keys to sign and to sign in.")
	}
	said := map[string]bool{} // the same words for two main keys are said once
	for _, way := range slices.Concat(ways.change, ways.stolen) {
		if way.command == "" && !said[way.words] {
			said[way.words] = true
			line("%s", way.words)
		}
	}
	return b.String()
}
