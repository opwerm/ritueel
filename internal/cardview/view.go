package cardview

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"ritueel.id/ritueel/internal/rootcard"
	"ritueel.id/ritueel/internal/wanted"
)

// Kind is the yes that a reset of a part needs.
type Kind int

// The kinds. The zero value is a refusal.
const (
	Refused Kind = iota
	NormalYes
	StrongerYes
)

// Verdict is the answer for one part.
type Verdict struct {
	Kind Kind
	// Refusals say why, for [Refused].
	Refusals []Refusal
	// Unknown is the number of keys in the part that ritueel does not know or that its records call never used, and
	// OldBackups the number of ended backup recovery keys in it.
	Unknown, OldBackups int
	// SecondLine is what the person types after the name of the card, for [StrongerYes]. It is never empty then,
	// and empty for the other kinds.
	SecondLine string
	Notes      []string
}

// Answer is one of the four answers of a key place. The zero value is "could not see".
type Answer int

// The answers.
const (
	CouldNotSee Answer = iota
	NoKey
	KnownKey
	UnknownKey
)

// Line is what is shown for one key place that is not empty.
type Line struct {
	Place  string
	Answer Answer
	Text   string
}

// PartView is what is shown for one part. Its zero value is a refused part.
type PartView struct {
	// Lines are the places that hold a key or were not seen: the unknown keys first, then the others in the order of
	// the card.
	Lines []Line
	// Empty is true only when every place of the part said that it holds no key. It is no yes.
	Empty bool
	// Summary is the sentence after the lines.
	Summary string
	Verdict Verdict
}

// View is the answer of [Of].
type View struct {
	PIV, OpenPGP, Passkeys PartView
	// Digest is over the serial number and all that was read. A later read of the same card gives the same digest.
	// It is not public: the serial number can be found from it.
	Digest [sha256.Size]byte
}

// Format prints a fixed text for every verb, so that the digest does not get into a log.
func (View) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("cardview.View{}")) }

// Part is the view of a part. A value that is no part gives a refused one.
func (v View) Part(p Part) PartView {
	switch p {
	case PartPIV:
		return v.PIV
	case PartOpenPGP:
		return v.OpenPGP
	case PartPasskeys:
		return v.Passkeys
	}
	return PartView{}
}

// everyPart stands for the whole card where a part is asked for.
const everyPart Part = 0

// partsThatAKeyInUseStops is the one place that says what a key in use stops. Record 0037, rule 8: a card that holds
// a key in use is not reset, so the whole card stops, passkeys too, whatever part holds the key. The argument is the
// part of the key. To allow a reset of the other parts, return it here; then [walk.gone] must also refuse every part
// that holds a key with no public key, because the record may name the wrong part.
func partsThatAKeyInUseStops(Part) Part { return everyPart }

// judgement collects the refusals of the three parts.
type judgement struct {
	reasons [PartPasskeys + 1]map[string]bool
}

// refuse refuses the part, and every part for [everyPart].
func (j *judgement) refuse(part Part, reason string) {
	for p := PartPIV; p <= PartPasskeys; p++ {
		if part != everyPart && part != p {
			continue
		}
		if j.reasons[p] == nil {
			j.reasons[p] = map[string]bool{}
		}
		j.reasons[p][reason] = true
	}
}

// Of judges the input.
func Of(in Input) View {
	var j judgement
	c := in.Card
	understood := cardValid(c)
	if !understood || c.Serial == 0 || !c.Whole {
		j.refuse(everyPart, ReasonNotReadable)
	}
	if !recordsValid(in) || !in.ListRead || !in.PlansRead {
		j.refuse(everyPart, ReasonRecords)
	}
	old, told := firmwareOld(c.Firmware)
	switch {
	case !told:
		j.refuse(everyPart, ReasonNotReadable)
	case old:
		j.refuse(everyPart, ReasonTooOld)
	}
	blocked := func(part Part, t Tri) {
		switch t {
		case No:
		case Yes:
			j.refuse(part, ReasonResetBlock)
		default:
			j.refuse(part, ReasonNotReadable)
		}
	}
	blocked(everyPart, c.ConfigLocked)
	blocked(everyPart, c.FIPS)
	blocked(everyPart, c.BioMultiProtocol)
	blocked(PartPIV, c.PIVBlocked)
	blocked(PartOpenPGP, c.OpenPGPBlocked)
	blocked(PartPasskeys, c.PasskeysBlocked)
	switch c.Passkeys {
	case Yes:
	case No:
		j.refuse(PartPasskeys, ReasonPartOff)
	default:
		j.refuse(PartPasskeys, ReasonNotReadable)
	}

	serial := wanted.SerialKey(strconv.FormatUint(uint64(c.Serial), 10))
	// A read that is not whole, and a card that is too old, have no place that holds no key.
	w := &walk{
		in: in, serial: serial, sure: c.Whole && told && !old, old: old, understood: understood,
		j: &j, found: map[int]bool{}, owners: map[string]bool{}, serials: serials(in),
	}
	w.index()
	// The owners of the card are known before the first line, which may name them.
	w.cardOwners()
	names := cardNames(in, serial)
	if inPlan(in, serial, names) {
		j.refuse(everyPart, ReasonInPlan)
	}
	known := len(names) > 0 || len(w.owners) > 0
	for _, f := range in.Folders {
		if !f.Readable && known {
			j.refuse(everyPart, ReasonFolder)
		}
		for _, r := range f.Cards {
			if wanted.SerialKey(r.Serial) != serial {
				continue
			}
			if r.Kind == wanted.CardServer {
				j.refuse(everyPart, ReasonNotReset)
			}
		}
	}

	v := View{Digest: digest(c)}
	v.PIV = w.part(PartPIV, pivIDs(), c.PIV)
	v.OpenPGP = w.part(PartOpenPGP, openPGPIDs(), c.OpenPGP)
	w.gone(&v)
	w.unknownHomes()
	w.oldMail()

	v.Passkeys = PartView{Summary: wordsPasskeys}
	j.conclude(PartPIV, &v.PIV.Verdict)
	j.conclude(PartOpenPGP, &v.OpenPGP.Verdict)
	j.conclude(PartPasskeys, &v.Passkeys.Verdict)
	return v
}

// conclude gives the verdict of a part its kind.
func (j *judgement) conclude(part Part, v *Verdict) {
	for _, r := range refusals {
		if j.reasons[part][r.Reason] {
			v.Refusals = append(v.Refusals, r)
		}
	}
	if v.OldBackups > 0 {
		v.Notes = append([]string{wordsOldBackups}, v.Notes...)
	}
	switch {
	case len(j.reasons[part]) > 0:
		v.Kind = Refused
	case part == PartPasskeys:
		v.Kind, v.SecondLine = StrongerYes, linePasskeys
	case v.Unknown > 0 || v.OldBackups > 0:
		v.Kind, v.SecondLine = StrongerYes, secondLine(v.Unknown, v.OldBackups)
	default:
		v.Kind = NormalYes
	}
}

func counted(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}

// secondLine says what is deleted beside what ritueel knows and may be lost. It never counts to 0.
func secondLine(unknown, backups int) string {
	var what []string
	if unknown > 0 {
		what = append(what, counted(unknown, "unknown key"))
	}
	if backups > 0 {
		what = append(what, counted(backups, "old backup key"))
	}
	return "delete " + strings.Join(what, " and ")
}

// firmwareOld says whether a version is older than 5.7.4. told is false for a text that is no version.
func firmwareOld(v string) (old, told bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false, false
	}
	var n [3]int
	for i, p := range parts {
		x, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return false, false
		}
		n[i] = int(x)
	}
	return slices.Compare(n[:], []int{5, 7, 4}) < 0, true
}

// cardNames are the names that this card has: in the list, in the card files and in the records of keys.
func cardNames(in Input, serial string) []string {
	var names []string
	if in.CardName != "" {
		names = append(names, in.CardName)
	}
	for _, c := range namedCards(in) {
		if wanted.SerialKey(c.Serial) == serial {
			names = append(names, c.Name)
		}
	}
	return names
}

// namedCards are the cards that the input knows with a name.
func namedCards(in Input) []Home {
	all := slices.Clone(in.ListCards)
	for _, f := range in.Folders {
		for _, r := range f.Cards {
			all = append(all, Home{Serial: r.Serial, Name: r.Name})
		}
		for _, k := range f.Keys {
			all = append(all, k.Homes...)
		}
	}
	return slices.DeleteFunc(all, func(h Home) bool { return h.Name == "" })
}

// inPlan is true when a stopped plan names this card by its serial number, or by a name that is not plainly the name
// of another card: a name of this card, and a name that nothing resolves.
func inPlan(in Input, serial string, names []string) bool {
	named := namedCards(in)
	same := func(a string) func(string) bool { return func(b string) bool { return strings.EqualFold(a, b) } }
	another := func(name string) bool {
		return !slices.ContainsFunc(names, same(name)) && slices.ContainsFunc(named, func(h Home) bool {
			// An entry without a serial number resolves nothing.
			k := wanted.SerialKey(h.Serial)
			return k != "0" && k != serial && same(name)(h.Name)
		})
	}
	return slices.ContainsFunc(in.Stops, func(s Stop) bool {
		return slices.ContainsFunc(s.Serials, func(x string) bool { return wanted.SerialKey(x) == serial }) ||
			slices.ContainsFunc(s.Names, func(x string) bool { return !another(x) })
	})
}

// serials are all the serial numbers that the input holds, as no text may.
func serials(in Input) []string {
	all := []string{strconv.FormatUint(uint64(in.Card.Serial), 10)}
	for _, h := range in.ListCards {
		all = append(all, h.Serial)
	}
	for _, f := range in.Folders {
		for _, r := range f.Cards {
			all = append(all, r.Serial)
		}
		for _, k := range f.Keys {
			for _, h := range k.Homes {
				all = append(all, h.Serial)
			}
		}
	}
	for _, s := range in.Stops {
		all = append(all, s.Serials...)
	}
	var out []string
	for _, s := range all {
		if k := wanted.SerialKey(s); k != "" && k != "0" {
			out = append(out, k)
		}
	}
	return out
}

// record is a key of a folder with its owner.
type record struct {
	Key
	owner  string
	public []byte
}

func (r record) test() bool  { return r.RecordTest && r.WantedTest }
func (r record) inUse() bool { return inUse(r.Key) }

// onlyPrinted is true for a record in use that only a fingerprint can be compared with.
func (r record) onlyPrinted() bool { return r.inUse() && len(r.Public) == 0 && r.PublicSHA256 == "" }

// printable is true for a fingerprint of the OpenPGP application that was set: 20 bytes, not all zero.
func printable(fingerprint []byte) bool {
	return len(fingerprint) == 20 && !bytes.Equal(fingerprint, make([]byte, 20))
}

// InUse reports whether the key is in use: not ended, made to the end, and no test key.
func InUse(k Key) bool { return inUse(k) }

func inUse(k Key) bool {
	return k.State != KeyEnded && k.State != KeyNeverUsed && (!k.RecordTest || !k.WantedTest)
}

func (r record) oldBackup() bool {
	return r.State == KeyEnded && r.Role == RoleBackupRecovery && !r.test()
}

func (r record) neverUsed() bool { return r.State == KeyNeverUsed && !r.test() }

func (r record) names(serial string) bool {
	return slices.ContainsFunc(r.Homes, func(h Home) bool { return wanted.SerialKey(h.Serial) == serial })
}

// rank orders the records of one key: the line shows the one that holds the card most.
func (r record) rank() int {
	switch {
	case r.inUse():
		return 5
	case r.test():
		return 1
	case r.oldBackup():
		return 4
	case r.State == KeyEnded:
		return 3
	}
	return 2
}

type walk struct {
	in     Input
	serial string
	sure   bool
	// old is true for a card that is refused for its firmware: that is its reason, and no other is needed for the
	// places that it is not believed about.
	old bool
	// understood is false when a place of the card is none that this package knows: then no part is called empty.
	understood bool
	j          *judgement
	records    []record
	// found are the records whose key a place of the card holds, by public key, or by fingerprint for a key in use.
	found map[int]bool
	// hidden is true when a place was not seen, or holds a key and shows no public key: then the card may hold a key
	// that no record can be compared with.
	hidden  bool
	owners  map[string]bool
	serials []string
}

func (w *walk) index() {
	for _, f := range w.in.Folders {
		for _, k := range f.Keys {
			w.records = append(w.records, record{Key: k, owner: f.Owner, public: canonical(k.Public)})
		}
	}
}

// matches are the records of the public key of a place, by the key in any form or by a digest of any form.
func (w *walk) matches(p Place) []int {
	public := canonical(p.Public)
	if public == nil {
		return nil
	}
	sums := digestsOfForms(p.Public)
	var out []int
	for i, r := range w.records {
		if bytes.Equal(r.public, public) || slices.Contains(sums, r.PublicSHA256) {
			out = append(out, i)
		}
	}
	return out
}

// printed are the records of the OpenPGP fingerprint of a place. They only ever add a refusal.
func (w *walk) printed(p Place) []int {
	var out []int
	for i, r := range w.records {
		if len(p.Fingerprint) > 0 && bytes.Equal(r.Fingerprint, p.Fingerprint) {
			out = append(out, i)
		}
	}
	return out
}

func (w *walk) cardOwners() {
	for _, f := range w.in.Folders {
		if slices.ContainsFunc(f.Cards, func(r CardRecord) bool { return wanted.SerialKey(r.Serial) == w.serial }) {
			w.owners[f.Owner] = true
		}
	}
	for _, r := range w.records {
		if r.names(w.serial) {
			w.owners[r.owner] = true
		}
	}
	for _, p := range slices.Concat(w.in.Card.PIV, w.in.Card.OpenPGP) {
		for _, i := range w.matches(p) {
			w.owners[w.records[i].owner] = true
		}
	}
}

func (w *walk) part(part Part, ids []string, places []Place) PartView {
	var view PartView
	var unknown, others []Line
	noKey, unseen, certificates := 0, 0, 0
	for _, id := range ids {
		var p Place
		n := 0
		for _, x := range places {
			if x.ID == id {
				p, n = x, n+1
			}
		}
		answer := CouldNotSee
		switch {
		case n != 1:
		case p.Presence == PlaceHasKey:
			answer = UnknownKey
		// A place that holds no key and says something of one is not believed.
		case p.Presence == PlaceNoKey && w.sure && len(p.Public) == 0 && len(p.Fingerprint) == 0 &&
			p.Algorithm == "" && p.Origin == "":
			answer = NoKey
		}
		// Every key that the card shows is judged, also of a place that is otherwise not believed.
		best, backup := -1, false
		for _, i := range w.matches(p) {
			w.found[i] = true
			r := w.records[i]
			if r.inUse() {
				w.j.refuse(partsThatAKeyInUseStops(part), ReasonInUse)
			}
			backup = backup || r.oldBackup()
			if best < 0 || r.rank() > w.records[best].rank() {
				best = i
			}
		}
		if backup {
			view.Verdict.OldBackups++
		}
		inUseByPrint := false
		for _, i := range w.printed(p) {
			if w.records[i].inUse() {
				inUseByPrint, w.found[i] = true, true
				w.j.refuse(partsThatAKeyInUseStops(part), ReasonInUse)
			}
		}
		// A record in use that has only a fingerprint cannot be compared with a key that the card gives none for.
		if part == PartOpenPGP && p.Presence == PlaceHasKey && !printable(p.Fingerprint) &&
			slices.ContainsFunc(w.records, record.onlyPrinted) {
			w.j.refuse(everyPart, ReasonRecords)
		}
		// A card that is too old is refused already; its places are not believed, which hides no key.
		if answer == CouldNotSee && !w.old || p.Presence == PlaceHasKey && len(p.Public) == 0 {
			w.hidden = true
		}
		// "Never used" is what the records here say. Another copy of the folder can know better, so the key counts as an
		// unknown one.
		unfinished := best >= 0 && w.records[best].neverUsed()
		if answer == UnknownKey && best >= 0 && !unfinished {
			answer = KnownKey
		}
		line := Line{Place: id, Answer: answer}
		switch answer {
		case NoKey:
			noKey++
			if p.Certificate != rootcard.NoCertificate {
				certificates++
			}
			continue
		case CouldNotSee:
			unseen++
			if !w.old {
				w.j.refuse(part, ReasonNotReadable)
			}
			line.Text = "Place " + id + ": the card does not say whether it holds a key."
			others = append(others, line)
		case KnownKey:
			words := w.knownWords(w.records[best])
			if inUseByPrint && !w.records[best].inUse() {
				words = wordsInUseByRecord
			}
			line.Text = "Place " + id + ": " + words
			others = append(others, line)
		case UnknownKey:
			view.Verdict.Unknown++
			if unfinished {
				line.Text = strings.TrimSpace("Place " + id + ": " + w.knownWords(w.records[best]) + " " + w.newerCopy())
			} else {
				line.Text = w.unknownWords(id, p)
			}
			if inUseByPrint {
				line.Text += " " + wordsInUseByRecord
			}
			unknown = append(unknown, line)
		}
	}
	view.Lines = slices.Concat(unknown, others)
	view.Empty = w.understood && noKey == len(ids)
	view.Summary = summary(w.understood && unseen == 0, noKey, certificates, len(ids))
	return view
}

// summary is the sentence after the lines. seen is false when a place of the part was not seen.
func summary(seen bool, noKey, certificates, places int) string {
	if !seen {
		return wordsNotSeenPart
	}
	var holds string
	switch {
	case certificates == 1:
		holds = "1 place holds a certificate."
	case certificates > 1:
		holds = strconv.Itoa(certificates) + " places hold a certificate."
	}
	var first string
	switch empty := noKey - certificates; {
	case noKey == places && certificates == 0:
		first = "This part is empty."
	case noKey == places:
		first = "No place holds a key."
	case empty == 1:
		first = "1 place is empty."
	case empty > 1:
		first = strconv.Itoa(empty) + " places are empty."
	}
	return strings.TrimSpace(first + " " + holds)
}

// gone refuses for a key in use that the records put on this card and that no place showed.
func (w *walk) gone(v *View) {
	missing := false
	for i, r := range w.records {
		if r.inUse() && r.names(w.serial) && !w.found[i] {
			missing = true
			w.j.refuse(partsThatAKeyInUseStops(r.Part), ReasonKeyGone)
		}
	}
	if !missing {
		return
	}
	// A key that the card holds and does not show may be the one that is missed.
	note := func(view *PartView, ids []string, places []Place) {
		for _, p := range places {
			if p.Presence == PlaceHasKey && len(p.Public) == 0 && slices.Contains(ids, p.ID) {
				view.Verdict.Notes = append(view.Verdict.Notes, fmt.Sprintf(wordsMayBeThatKey, p.ID))
			}
		}
	}
	note(&v.PIV, pivIDs(), w.in.Card.PIV)
	note(&v.OpenPGP, openPGPIDs(), w.in.Card.OpenPGP)
}

// unknownHomes refuses a card that may hide a key in use whose homes nobody knows. A card that shows every key is
// judged by the keys alone.
func (w *walk) unknownHomes() {
	unknown := func(r record) bool { return r.inUse() && r.HomesTold != Yes && r.HomesTold != NoCard }
	if w.hidden && slices.ContainsFunc(w.records, unknown) {
		w.j.refuse(everyPart, ReasonRecords)
	}
}

// oldMail refuses for an ended encryption key, or another ended key that can have opened mail, that a place of this card
// shows, or that the records put on a card that may hide it. No card file frees the card of such a key. It refuses too
// for a card file that says [Yes], unless all that is known of the card is test data.
func (w *walk) oldMail() {
	var here []int
	for _, p := range slices.Concat(w.in.Card.PIV, w.in.Card.OpenPGP) {
		here = append(append(here, w.matches(p)...), w.printed(p)...)
	}
	for i, r := range w.records {
		if (r.Role == RoleEncryption || r.OpensMail) && r.State == KeyEnded && !r.test() &&
			(slices.Contains(here, i) || w.hidden && r.names(w.serial)) {
			w.j.refuse(everyPart, ReasonOldMail)
		}
	}
	if slices.ContainsFunc(w.cardFiles(), func(c CardRecord) bool { return c.OldMail == Yes }) && !w.onlyTests() {
		w.j.refuse(everyPart, ReasonOldMail)
	}
}

// cardFiles are the card files of this card in every folder.
func (w *walk) cardFiles() []CardRecord {
	var out []CardRecord
	for _, f := range w.in.Folders {
		for _, c := range f.Cards {
			if wanted.SerialKey(c.Serial) == w.serial {
				out = append(out, c)
			}
		}
	}
	return out
}

// onlyTests is true when every card file of this card, every record that names it and every record of a key that it shows
// carries both marks of a test, and the card hides no key and shows none that no record explains.
func (w *walk) onlyTests() bool {
	if w.hidden || !w.sure || !w.understood {
		return false
	}
	noTest := func(i int) bool { return !w.records[i].test() }
	for _, p := range slices.Concat(w.in.Card.PIV, w.in.Card.OpenPGP) {
		known := w.matches(p)
		if p.Presence != PlaceNoKey && len(known) == 0 || slices.ContainsFunc(slices.Concat(known, w.printed(p)), noTest) {
			return false
		}
	}
	return !slices.ContainsFunc(w.records, func(r record) bool { return r.names(w.serial) && !r.test() }) &&
		!slices.ContainsFunc(w.cardFiles(), func(c CardRecord) bool { return !c.RecordTest || !c.WantedTest })
}

// maxName is the most characters of a name of the input that a sentence repeats.
const maxName = 64

// clean is a text of the input as it can stand in a sentence: only what can be seen, never a whole serial number of
// the input, not longer than [maxName], and in quotation marks when it could read as a sentence of its own.
func (w *walk) clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	// What is left after one removal can be a serial number again.
	for again := true; again; {
		again = false
		for _, x := range w.serials {
			if strings.Contains(s, x) {
				s, again = strings.ReplaceAll(s, x, ""), true
			}
		}
	}
	if r := []rune(s); len(r) > maxName {
		s = string(r[:maxName])
	}
	if strings.Contains(s, ".") {
		s = `"` + strings.ReplaceAll(s, `"`, "'") + `"`
	}
	return s
}

func roleWords(r Role) string {
	switch r {
	case RoleRoot:
		return "root key"
	case RoleMainKey:
		return "main GPG key"
	case RoleSigning:
		return "GPG signing key"
	case RoleEncryption:
		return "GPG encryption key"
	case RoleAuthentication:
		return "GPG sign-in key"
	case RoleBackupRecovery:
		return "backup recovery key"
	}
	return "key"
}

func (w *walk) knownWords(r record) string {
	owner := w.clean(r.owner)
	if owner == "" {
		owner = "an owner without a name"
	}
	switch {
	case r.test() && r.State != KeyNeverUsed:
		return "a test key of " + owner + "."
	case r.State == KeyNeverUsed:
		return "a key of a step that did not finish. Your records here say that it was never used."
	case r.State == KeyEnded:
		text := "the old " + roleWords(r.Role) + " of " + owner + ". Ended"
		if !r.EndedOn.IsZero() {
			text += " on " + r.EndedOn.UTC().Format("2 Jan 2006")
		}
		return text + "."
	}
	text := "the " + roleWords(r.Role) + " of " + owner + ". In use."
	// The second card holds this very key, or, for a root, the other key of the same root.
	other, name := r.Partner == Yes, ""
	if other {
		name = w.clean(r.PartnerName)
	}
	for _, h := range r.Homes {
		if wanted.SerialKey(h.Serial) == w.serial {
			continue
		}
		other = true
		if name == "" {
			name = w.clean(h.Name)
		}
	}
	switch {
	case name != "":
		text += " The second card is " + name + "."
	case other:
		text += " There is a second card."
	case r.Partner == No && (r.Role == RoleRoot || r.Role == RoleMainKey):
		text += " " + wordsNoSecondCard
	}
	return text
}

func (w *walk) unknownWords(id string, p Place) string {
	text := "Place " + id + ": a key that ritueel does not know."
	// The name of an algorithm is short and of plain characters; anything else is not repeated.
	if a := w.clean(p.Algorithm); a != "" && len(a) <= 20 && !strings.ContainsFunc(a, func(r rune) bool {
		return r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != ' ' && r != '-'
	}) {
		text += " " + a + "."
	}
	if p.Certificate == rootcard.Placeholder {
		// ritueel writes such a certificate only into a used root slot.
		text += " " + wordsOurKey
	} else {
		var how string
		switch p.Origin {
		case "generated":
			how = "Made on this card"
		case "imported":
			how = "Copied onto this card"
		}
		if how != "" {
			if p.Certificate == rootcard.OtherCertificate {
				how += ", with a certificate"
			}
			text += " " + how + "."
		}
		text += " " + wordsAnotherProgram
	}
	return strings.TrimSpace(text + " " + w.newerCopy())
}

// newerCopy asks for a newer copy of the folders of the owners of this card, "" when it has none with a name.
func (w *walk) newerCopy() string {
	var owners []string
	for o := range w.owners {
		if o = w.clean(o); o != "" {
			owners = append(owners, o)
		}
	}
	slices.Sort(owners)
	if owners = slices.Compact(owners); len(owners) == 0 {
		return ""
	}
	return fmt.Sprintf(wordsNewerCopy, strings.Join(owners, " or "))
}
