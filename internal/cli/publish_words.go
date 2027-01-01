//go:build !offline

package cli

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/publish"
)

// The words of publish are those of the Publish page of the app where both say the same thing. Every text of a server or of
// a copy is escaped before it is written: the output reaches a terminal.

// publishWords writes the words of one run.
type publishWords struct {
	keys       []*publish.Key
	cards      map[string]string
	encryption string
	now        time.Time
	// test is true for a test key, which is never sent.
	test bool
}

func (p *publishing) words() publishWords {
	return publishWords{keys: p.keys, cards: p.cards, encryption: p.encryption, now: p.Env.Now(), test: p.state.Test}
}

// noServer is a run with no server to ask.
func (publishWords) noServer(leftOut bool) string {
	if leftOut {
		return "Every key server on your list is left out. Nothing is sent.\n"
	}
	return "No key server is on your list. Nothing is sent.\n"
}

// nameOf names a main key: "your key" when the run has one, and else its label. A standby key is always named as one.
func (w publishWords) nameOf(k *publish.Key) string {
	switch {
	case k.Standby:
		return "your standby key " + k.Label
	case len(w.keys) == 1:
		return "your key"
	}
	return "your key " + k.Label
}

// looked says for each server what it has.
func (w publishWords) looked(seen []publish.ServerSeen) string {
	var b strings.Builder
	for _, s := range seen {
		b.WriteString(s.Server + "\n")
		for _, k := range s.Keys {
			w.seen(&b, k)
			if k.State == publish.StateNoAnswer {
				break // the same is true for every key after it
			}
		}
	}
	return b.String()
}

func (w publishWords) seen(b *strings.Builder, s publish.Seen) {
	line := func(format string, args ...any) { fmt.Fprintf(b, "  "+format+"\n", args...) }
	name := w.nameOf(s.Key)
	switch s.State {
	case publish.StateSame:
		line("It has the newest copy of %s.", name)
	case publish.StateNotThere:
		if !s.Key.IsSent() {
			line("%s is not there, as it should be. ritueel sends a standby key only when you name it: --key %s.", upperFirst(name), s.Key.Label)
			break
		}
		line("It has no copy of %s.", name)
	case publish.StateNoAnswer:
		line("No answer: %s.", publish.CauseWords(s.Cause))
		line("ritueel does not know whether your key is there, and sends nothing to it. Try again later.")
	case publish.StateNotRead:
		line("It gave an answer that ritueel cannot read as your key.")
		line("ritueel does not know what is there, and sends nothing to it.")
	case publish.StateWaitsForMail:
		line("It has the newest copy of %s, and waits for your click in its mail for: %s.", name, publish.UserIDWords(s.Hidden))
		line("Until then others find your key there by its fingerprint only. keys publish --new-mail asks for a new mail.")
	case publish.StateOlder:
		line("The copy of %s there is older:", name)
	case publish.StateHasMore:
		line("The copy of %s there has something that your copy does not have:", name)
	}
	w.differences(b, s)
	if s.State == publish.StateOlder && !s.Key.IsSent() {
		line("ritueel sends a standby key only when you name it: --key %s.", s.Key.Label)
	}
}

// differences lists what each side has. What only the server has comes last, with what it can mean.
func (w publishWords) differences(b *strings.Builder, s publish.Seen) {
	for _, l := range w.names().Here(s.Here) {
		b.WriteString("    " + l + "\n")
	}
	if len(s.There) == 0 {
		return
	}
	for _, l := range w.names().There(s.There) {
		b.WriteString("    " + l + "\n")
	}
	b.WriteString("    " + publish.Meaning(s.There) + "\n")
}

func (w publishWords) names() publish.Names {
	return publish.Names{Cards: w.cards, Encryption: w.encryption}
}

// dayKey is [publish.Names.DayKey].
func (w publishWords) dayKey(fingerprint string, can uint8) string {
	return w.names().DayKey(fingerprint, can)
}

// question is what the one yes is about: every server by name, what is sent with every name and address in it, and that it is
// for ever (record 0021, rule 3).
func (w publishWords) question(orders []publish.Order) string {
	var servers []string
	what := "your public key"
	for _, o := range orders {
		servers = append(servers, o.Server)
		if i := slices.IndexFunc(o.Keys, func(k *publish.Key) bool { return k.Standby }); i >= 0 { // it was named, so it is the only key of the run
			what = "the public part of " + w.nameOf(o.Keys[i])
		}
	}
	return "\nThis will be sent:\n" + strings.Join(publish.Offer(orders, w.nameOf), "\n") +
		fmt.Sprintf("\nSend %s to %s? Type yes, and press Enter:\n", what, strings.Join(servers, " and "))
}

// sent says for each server what happened, from its answer and from what it showed afterwards.
func (w publishWords) sent(all []publish.Sent) string {
	var b strings.Builder
	for _, s := range all {
		b.WriteString(s.Server + "\n")
		for _, o := range s.Outcomes {
			w.outcome(&b, o)
		}
		b.WriteString("  Read back:\n")
		for _, k := range s.After.Keys {
			var one strings.Builder
			w.seen(&one, k)
			for _, l := range strings.SplitAfter(strings.TrimSuffix(one.String(), "\n"), "\n") {
				b.WriteString("  " + l)
			}
			b.WriteString("\n")
			if k.State == publish.StateNoAnswer {
				break
			}
		}
	}
	return b.String()
}

func (w publishWords) outcome(b *strings.Builder, o publish.Outcome) {
	name := w.nameOf(o.Key)
	switch {
	case o.Refused && o.Words != "":
		fmt.Fprintf(b, "  It did not take %s. It said: \"%s\"\n", name, o.Words)
	case o.Refused:
		fmt.Fprintf(b, "  It did not take %s, and did not say why.\n", name)
	case !o.Taken:
		fmt.Fprintf(b, "  It is not known whether it took %s: %s.\n", name, publish.CauseWords(o.Cause))
	default:
		fmt.Fprintf(b, "  It took %s.\n", name)
	}
	if o.Mailed {
		b.WriteString("  It said that it mails each address in your key. Click the link in that mail: only then your address can be found there.\n")
	}
	if o.MailCause != nil {
		fmt.Fprintf(b, "  It did not say that it mails your addresses: %s. keys publish --new-mail asks again.\n", publish.CauseWords(o.MailCause))
	}
}

// gitHub says what the public list of a name has, and what the person does there by hand (record 0021, rules 5 and 6).
func (w publishWords) gitHub(g publish.GitHubSeen) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "  "+format+"\n", args...) }
	b.WriteString("The public list of " + g.Name + " on GitHub\n")
	switch g.State {
	case publish.StateNotThere:
		line("GitHub has no public list for this name.")
		return b.String()
	case publish.StateNoAnswer:
		line("No answer: %s. ritueel does not know what is there.", publish.CauseWords(g.Cause))
		return b.String()
	case publish.StateNotRead:
		line("GitHub gave an answer that ritueel cannot read. It does not know what is there.")
		return b.String()
	}
	var add []*publish.Key
	for _, s := range g.Keys {
		name := w.nameOf(s.Key)
		switch s.State {
		case publish.StateNotThere:
			if !s.Key.IsSent() {
				line("%s is not in the list, as it should be.", upperFirst(name))
				continue
			}
			line("%s is not in the list.", upperFirst(name))
			if s.Key.Active {
				add = append(add, s.Key)
			}
			continue
		case publish.StateSame:
			line("The list has the newest copy of %s.", name)
		case publish.StateHasMore:
			line("The copy of %s in the list has something that your copy does not have:", name)
			w.differences(&b, s)
		default:
			line("The copy of %s in the list is older:", name)
			w.differences(&b, s)
		}
		if !s.Key.IsSent() {
			line("Others do not need a standby key. To take it off the list, delete the entry with the key ID %s:", keyID(s.Key))
			line("  %s", publish.GitHubKeysPage)
			continue
		}
		if s.State != publish.StateOlder {
			continue
		}
		line("GitHub cannot change a key. Open your keys there, and delete the entry with the key ID %s:", keyID(s.Key))
		line("  %s", publish.GitHubKeysPage)
		line("Leave the other entries: an older main key has another ID.")
		add = append(add, s.Key)
	}
	if g.Others > 0 {
		line("Other keys in the list: %d. They are not of this bundle.", g.Others)
	}
	if len(add) > 0 {
		for _, k := range add {
			line("To add %s: write it into a new file with %s.", w.nameOf(k), saveCommand(k))
		}
		line("Open the page of GitHub for a new GPG key:")
		line("  %s", publish.GitHubNewKeyPage)
		line("There paste the text of the file, press \"Add GPG key\", and confirm that it is you. Then let ritueel look again.")
	}
	line("This name lists these keys. ritueel cannot see whose account that is, and never signs in to GitHub.")
	return b.String()
}

// saveCommand writes the key into a file. Without --key it is the key in use.
func saveCommand(k *publish.Key) string {
	if k.Active {
		return "ritueel keys publish --save FILE"
	}
	return "ritueel keys publish --key " + k.Label + " --save FILE"
}

// keyID is the last 16 digits of the fingerprint, as GitHub shows it.
func keyID(k *publish.Key) string { return strings.ToUpper(k.Fingerprint[len(k.Fingerprint)-16:]) }

func upperFirst(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// beforeOlder names the servers before they are asked, and what each of them learns (record 0021, rule 9).
func (w publishWords) beforeOlder(servers []string, github bool) string {
	names := slices.Clone(servers)
	if github {
		names = append(names, "GitHub")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "ritueel now asks: %s.\n", strings.Join(names, ", "))
	b.WriteString("Each of them sees which key is looked for, by its fingerprint, and the network address of this computer. No key is sent.\n")
	if github {
		b.WriteString("GitHub sees the user name in place of the fingerprint.\n")
	}
	return b.String()
}

// found lists the day-to-day keys of the copies in their groups (record 0021, rule 10). silent are the servers that gave no
// answer: what they have is not known.
func (w publishWords) found(all []publish.Found, silent []string) string {
	var b strings.Builder
	for _, s := range silent {
		fmt.Fprintf(&b, "%s gave no answer. A key that only it has is not in this list.\n", s)
	}
	if len(all) == 0 {
		return b.String() + "No day-to-day key was found in the copies that were read.\n"
	}
	heads := map[publish.Group]string{
		publish.OnCard:       "Keys on a card you have:",
		publish.PlaceUnknown: "Still valid, and ritueel does not know where the key is:",
		publish.OnlyOnGitHub: "Still valid, and only in the list on GitHub:",
		publish.AlreadyEnded: "Already ended:",
	}
	last, valid := publish.Group(""), false
	for _, f := range all {
		valid = valid || f.Group != publish.AlreadyEnded
		if f.Group != last {
			b.WriteString(heads[f.Group] + "\n")
			last = f.Group
		}
		what := w.dayKey(f.Fingerprint, f.Can)
		if !strings.HasSuffix(what, f.Fingerprint) {
			what += ", " + f.Fingerprint
		}
		if !f.Ends.IsZero() {
			what += ", " + publish.Until(f.Ends)
		}
		fmt.Fprintf(&b, "  %s\n    found at %s\n", what, strings.Join(f.Places, ", "))
		if !f.Own {
			b.WriteString("    Your copy does not have it. Did you make this key? If you did not, somebody else can use your main key.\n")
			fmt.Fprintf(&b, "    Answer with --mine %s or --not-mine %s\n", f.Fingerprint, f.Fingerprint)
		}
		if f.Group == publish.AlreadyEnded && len(f.ValidAt) > 0 && (f.Ends.IsZero() || f.Ends.After(w.now)) {
			fmt.Fprintf(&b, "    still shown as valid at %s\n", strings.Join(f.ValidAt, ", "))
		}
	}
	if valid {
		b.WriteString("For each key that is still valid you can say: --unused FINGERPRINT when you do not use it any more, " +
			"--lost FINGERPRINT when it is lost or stolen. ritueel ends none by itself.\n")
	}
	return b.String()
}

// withFingerprint names a day-to-day key, always with its fingerprint. What it can do is not repeated for a key of a card.
func (w publishWords) withFingerprint(fingerprint string) string {
	what := w.dayKey(fingerprint, 0)
	if !strings.HasSuffix(what, fingerprint) {
		what += ", " + fingerprint
	}
	return what
}

// endPlanRef is the member "end_plan".
func endPlanRef(p publish.Plan) *EndPlanRef {
	ref := &EndPlanRef{End: []EndingRef{}, Add: []string{}, Stolen: []string{}, Undecided: []string{}}
	for _, e := range p.End {
		ref.End = append(ref.End, EndingRef{Fingerprint: e.Fingerprint, Label: e.Main.Label, Reason: e.Reason.Text})
	}
	for _, f := range p.Add {
		ref.Add = append(ref.Add, f.Fingerprint)
	}
	for _, k := range p.Stolen {
		ref.Stolen = append(ref.Stolen, k.Label)
	}
	for _, f := range p.Open {
		ref.Undecided = append(ref.Undecided, f.Fingerprint)
	}
	return ref
}

// The members of the JSON object.

// serverRefs are the member servers. sent are the results of a send, for the servers that got one.
func serverRefs(seen []publish.ServerSeen, sent []publish.Sent) []ServerRef {
	var out []ServerRef
	for _, s := range seen {
		ref := ServerRef{Server: s.Server, Keys: keyRefs(s.Keys)}
		if i := slices.IndexFunc(sent, func(o publish.Sent) bool { return o.Server == s.Server }); i >= 0 {
			for _, o := range sent[i].Outcomes {
				at := slices.IndexFunc(s.Keys, func(k publish.Seen) bool { return k.Key == o.Key })
				ref.Keys[at].Sent, ref.Keys[at].Mailed = outcomeWord(o), o.Mailed
			}
		}
		out = append(out, ref)
	}
	return out
}

func outcomeWord(o publish.Outcome) string {
	switch {
	case o.Taken:
		return "taken"
	case o.Refused:
		return "refused"
	}
	return "not-known"
}

func keyRefs(keys []publish.Seen) []ServerKeyRef {
	out := make([]ServerKeyRef, 0, len(keys))
	for _, k := range keys {
		out = append(out, ServerKeyRef{
			Label: k.Key.Label, Fingerprint: k.Key.Fingerprint, Standby: k.Key.Standby, State: string(k.State),
			Lacks: differenceRefs(k.Here), OnlyThere: differenceRefs(k.There),
		})
	}
	return out
}

// differenceRefs leaves out the text of a user ID: it is personal.
func differenceRefs(ds []publish.Difference) []DifferenceRef {
	var out []DifferenceRef
	for _, d := range ds {
		ref := DifferenceRef{Object: string(d.Object), Change: string(d.Change), Fingerprint: d.Fingerprint}
		if !d.Until.IsZero() {
			ref.Until = d.Until.UTC().Format(time.RFC3339)
		}
		out = append(out, ref)
	}
	return out
}

func gitHubRef(g publish.GitHubSeen) *GitHubRef {
	ref := &GitHubRef{List: "read", OtherKeys: g.Others}
	if g.State != "" {
		ref.List = string(g.State)
		return ref
	}
	ref.Keys = keyRefs(g.Keys)
	return ref
}

func foundRefs(all []publish.Found) []FoundKeyRef {
	var out []FoundKeyRef
	for _, f := range all {
		ref := FoundKeyRef{Fingerprint: f.Fingerprint, Label: f.Main.Label, Group: string(f.Group), OwnCopy: f.Own, Places: f.Places, ValidAt: f.ValidAt}
		if ref.ValidAt == nil {
			ref.ValidAt = []string{}
		}
		if !f.Ends.IsZero() {
			ref.EndsAt = f.Ends.UTC().Format(time.RFC3339)
		}
		out = append(out, ref)
	}
	return out
}

// seenWarnings are the codes of what a script must not miss, each once.
func seenWarnings(seen []publish.ServerSeen) []string {
	silent, extra := false, false
	for _, s := range seen {
		silent = silent || !s.Known()
		for _, k := range s.Keys {
			extra = extra || slices.ContainsFunc(k.There, func(d publish.Difference) bool { return d.Object == publish.Subkey && d.Change == publish.New })
		}
	}
	var out []string
	if silent {
		out = append(out, WarnNoAnswer)
	}
	if extra {
		out = append(out, WarnKeyNotYours)
	}
	return out
}
