package cardview

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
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
	// Unknown is the number of keys in the part that ritueel does not know.
	Unknown int
	// OldBackups is true when the card holds an ended backup recovery key; Notes then says so.
	OldBackups bool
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
	// Lines are the places that are not empty: the unknown keys first, then the others in the order of the card.
	Lines []Line
	// Empty is true only when every place of the part said that it holds no key.
	Empty bool
	// Summary is the sentence after the lines.
	Summary string
	Verdict Verdict
}

// View is the answer of [Of].
type View struct {
	PIV, OpenPGP, Passkeys PartView
	// Digest is over the serial number and all that was read. A later read of the same card gives the same digest.
	Digest [sha256.Size]byte
}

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

// judgement collects the refusals of the three parts.
type judgement struct {
	reasons [PartPasskeys + 1]map[string]bool
}

// refuse refuses the part, and every part for 0.
func (j *judgement) refuse(part Part, reason string) {
	for p := PartPIV; p <= PartPasskeys; p++ {
		if part != 0 && part != p {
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
	if !valid(in) {
		j.refuse(0, ReasonNotReadable)
	}
	serial := wanted.SerialKey(strconv.FormatUint(uint64(in.Card.Serial), 10))
	c := in.Card
	if c.Serial == 0 || !c.Whole || !in.ListRead || !in.PlansRead {
		j.refuse(0, ReasonNotReadable)
	}
	old, told := firmwareOld(c.Firmware)
	switch {
	case !told:
		j.refuse(0, ReasonNotReadable)
	case old:
		j.refuse(0, ReasonTooOld)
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
	blocked(0, c.ConfigLocked)
	blocked(0, c.FIPS)
	blocked(0, c.BioMultiProtocol)
	blocked(PartPIV, c.PIVBlocked)
	blocked(PartOpenPGP, c.OpenPGPBlocked)
	blocked(PartPasskeys, c.PasskeysBlocked)
	if c.Passkeys != Yes {
		j.refuse(PartPasskeys, ReasonNotReadable)
	}

	names := cardNames(in, serial)
	if inPlan(in.Stops, serial, names) {
		j.refuse(0, ReasonInPlan)
	}
	for _, f := range in.Folders {
		if !f.Readable && len(names) > 0 {
			j.refuse(0, ReasonFolder)
		}
		for _, r := range f.Cards {
			if wanted.SerialKey(r.Serial) != serial {
				continue
			}
			if r.Kind == wanted.CardServer || r.OldMail == Yes {
				j.refuse(0, ReasonNotReset)
			}
		}
	}

	// A read that is not whole, and a card that is too old, have no place that holds no key.
	sure := c.Whole && told && !old
	w := &walk{in: in, serial: serial, sure: sure, old: old, j: &j, found: map[int]bool{}, owners: map[string]bool{}}
	w.index()
	// The owners of the card are known before the first line, which may name them.
	w.cardOwners()
	v := View{Digest: digest(c)}
	v.PIV = w.part(PartPIV, pivIDs(), c.PIV)
	v.OpenPGP = w.part(PartOpenPGP, openPGPIDs(), c.OpenPGP)
	w.gone()

	passkeys := PartView{Summary: wordsPasskeys}
	for _, p := range []*PartView{&v.PIV, &v.OpenPGP, &passkeys} {
		part := PartPIV
		switch p {
		case &v.OpenPGP:
			part = PartOpenPGP
		case &passkeys:
			part = PartPasskeys
		}
		verdict := &p.Verdict
		for _, r := range refusals {
			if j.reasons[part][r.Reason] {
				verdict.Refusals = append(verdict.Refusals, r)
			}
		}
		switch {
		case len(j.reasons[part]) > 0:
			verdict.Kind = Refused
		case part == PartPasskeys || verdict.Unknown > 0 || verdict.OldBackups:
			verdict.Kind = StrongerYes
		default:
			verdict.Kind = NormalYes
		}
	}
	v.Passkeys = passkeys
	return v
}

// valid is false when the input holds a value that this package does not know, or lacks one that it needs.
func valid(in Input) bool {
	tri := func(t Tri) bool { return t >= Unknown && t <= No }
	c := in.Card
	for _, t := range []Tri{c.Passkeys, c.PIVBlocked, c.OpenPGPBlocked, c.PasskeysBlocked, c.ConfigLocked, c.FIPS, c.BioMultiProtocol} {
		if !tri(t) {
			return false
		}
	}
	for _, group := range []struct {
		ids    []string
		places []Place
	}{{pivIDs(), c.PIV}, {openPGPIDs(), c.OpenPGP}} {
		seen := map[string]bool{}
		for _, p := range group.places {
			if !slices.Contains(group.ids, p.ID) || seen[p.ID] || p.Presence < PlaceNotSeen || p.Presence > PlaceHasKey ||
				p.Certificate < rootcard.NoCertificate || p.Certificate > rootcard.OtherCertificate {
				return false
			}
			seen[p.ID] = true
		}
	}
	for _, f := range in.Folders {
		for _, k := range f.Keys {
			if k.Role < RoleRoot || k.Role > RoleOther || k.State < KeyInUse || k.State > KeyNeverUsed ||
				k.Part != 0 && k.Part != PartPIV && k.Part != PartOpenPGP {
				return false
			}
			for _, h := range k.Homes {
				if wanted.SerialKey(h.Serial) == "" {
					return false
				}
			}
		}
		for _, r := range f.Cards {
			kinds := []wanted.CardKind{wanted.CardRoot, wanted.CardDayToDay, wanted.CardServer, wanted.CardRehearsal}
			if wanted.SerialKey(r.Serial) == "" || !slices.Contains(kinds, r.Kind) || r.OldMail != Yes && r.OldMail != No {
				return false
			}
		}
	}
	for _, s := range in.Stops {
		if s.CardsTold != Yes {
			return false
		}
		for _, x := range s.Serials {
			if wanted.SerialKey(x) == "" {
				return false
			}
		}
	}
	return true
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
	for _, f := range in.Folders {
		for _, r := range f.Cards {
			if r.Name != "" && wanted.SerialKey(r.Serial) == serial {
				names = append(names, r.Name)
			}
		}
		for _, k := range f.Keys {
			for _, h := range k.Homes {
				if h.Name != "" && wanted.SerialKey(h.Serial) == serial {
					names = append(names, h.Name)
				}
			}
		}
	}
	return names
}

func inPlan(stops []Stop, serial string, names []string) bool {
	return slices.ContainsFunc(stops, func(s Stop) bool {
		return slices.ContainsFunc(s.Serials, func(x string) bool { return wanted.SerialKey(x) == serial }) ||
			slices.ContainsFunc(s.Names, func(x string) bool {
				return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(x, n) })
			})
	})
}

// canonical is the one form of a public key, whatever form it came in.
func canonical(public []byte) []byte {
	if len(public) == 0 {
		return nil
	}
	if k, err := x509.ParsePKIXPublicKey(public); err == nil {
		switch k := k.(type) {
		case *ecdsa.PublicKey:
			if e, err := k.ECDH(); err == nil {
				return e.Bytes()
			}
		case ed25519.PublicKey:
			return k
		case *ecdh.PublicKey:
			return k.Bytes()
		}
		return public
	}
	// The OpenPGP format writes a point of Curve25519 with 0x40 before it.
	if len(public) == 33 && public[0] == 0x40 {
		return public[1:]
	}
	return public
}

func sum(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// record is a key of a folder with its owner.
type record struct {
	Key
	owner  string
	public []byte
}

func (r record) test() bool  { return r.RecordTest && r.WantedTest }
func (r record) inUse() bool { return r.State != KeyEnded && r.State != KeyNeverUsed && !r.test() }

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
	case r.State == KeyEnded && r.Role == RoleBackupRecovery:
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
	old     bool
	j       *judgement
	records []record
	// found are the records whose public key a place of the card holds.
	found  map[int]bool
	owners map[string]bool
}

func (w *walk) index() {
	for _, f := range w.in.Folders {
		for _, k := range f.Keys {
			w.records = append(w.records, record{Key: k, owner: f.Owner, public: canonical(k.Public)})
		}
	}
}

// matches are the records of the public key of a place.
func (w *walk) matches(p Place) []int {
	public := canonical(p.Public)
	if public == nil {
		return nil
	}
	given, short := sum(p.Public), sum(public)
	var out []int
	for i, r := range w.records {
		if bytes.Equal(r.public, public) || r.PublicSHA256 != "" && (r.PublicSHA256 == given || r.PublicSHA256 == short) {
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
		if p.Presence == PlaceHasKey {
			for _, i := range w.matches(p) {
				w.owners[w.records[i].owner] = true
			}
		}
	}
}

func (w *walk) part(part Part, ids []string, places []Place) PartView {
	var view PartView
	var unknown, others []Line
	noKey, unseen := 0, 0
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
		// A place that holds no key and gives a public key is not believed.
		case p.Presence == PlaceNoKey && w.sure && len(p.Public) == 0:
			answer = NoKey
		}
		// Every key that the card shows is judged, also of a place that is otherwise not believed.
		matched := w.matches(p)
		best := -1
		for _, i := range matched {
			w.found[i] = true
			r := w.records[i]
			if r.inUse() {
				w.j.refuse(part, ReasonInUse)
			}
			if r.State == KeyEnded && r.Role == RoleBackupRecovery && !r.test() {
				view.Verdict.OldBackups = true
			}
			if best < 0 || r.rank() > w.records[best].rank() {
				best = i
			}
		}
		if len(p.Fingerprint) > 0 {
			for _, r := range w.records {
				if r.inUse() && bytes.Equal(r.Fingerprint, p.Fingerprint) {
					w.j.refuse(part, ReasonInUse)
				}
			}
		}
		if answer == UnknownKey && best >= 0 {
			answer = KnownKey
		}
		switch answer {
		case NoKey:
			noKey++
			continue
		case CouldNotSee:
			unseen++
			if !w.old {
				w.j.refuse(part, ReasonNotReadable)
			}
			others = append(others, Line{Place: id, Answer: answer, Text: "Place " + id + ": the card does not say whether it holds a key."})
		case KnownKey:
			others = append(others, Line{Place: id, Answer: answer, Text: "Place " + id + ": " + w.knownWords(w.records[best])})
		case UnknownKey:
			view.Verdict.Unknown++
			unknown = append(unknown, Line{Place: id, Answer: answer, Text: w.unknownWords(id, p)})
		}
	}
	view.Lines = append(unknown, others...)
	if view.Verdict.OldBackups {
		view.Verdict.Notes = []string{wordsOldBackups}
	}
	switch {
	case unseen > 0:
		view.Summary = wordsNotSeenPart
	case noKey == len(ids):
		view.Empty = true
		view.Summary = "This part is empty."
	case noKey == 1:
		view.Summary = "1 place is empty."
	case noKey > 1:
		view.Summary = fmt.Sprintf("%d places are empty.", noKey)
	}
	return view
}

// gone refuses the part of a key in use that the records put on this card and that no place showed.
func (w *walk) gone() {
	for i, r := range w.records {
		if r.inUse() && r.names(w.serial) && !w.found[i] {
			w.j.refuse(r.Part, ReasonKeyGone)
		}
	}
}

// clean is a text of the input as it can stand in a sentence: only what can be seen, and never the serial number.
func (w *walk) clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if w.in.Card.Serial != 0 {
		s = strings.ReplaceAll(s, strconv.FormatUint(uint64(w.in.Card.Serial), 10), "")
	}
	for _, r := range w.records {
		for _, h := range r.Homes {
			if x := wanted.SerialKey(h.Serial); len(x) > 4 {
				s = strings.ReplaceAll(s, x, "")
			}
		}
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
		return "a key of a step that did not finish. It was never used."
	case r.State == KeyEnded:
		text := "the old " + roleWords(r.Role) + " of " + owner + ". Ended"
		if !r.EndedOn.IsZero() {
			text += " on " + r.EndedOn.UTC().Format("2 Jan 2006")
		}
		return text + "."
	}
	text := "the " + roleWords(r.Role) + " of " + owner + ". In use."
	here, other, name := false, false, ""
	for _, h := range r.Homes {
		if wanted.SerialKey(h.Serial) == w.serial {
			here = true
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
	case here && (r.Role == RoleRoot || r.Role == RoleMainKey):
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
	var owners []string
	for o := range w.owners {
		if o = w.clean(o); o != "" {
			owners = append(owners, o)
		}
	}
	slices.Sort(owners)
	if len(owners) > 0 {
		text += " " + fmt.Sprintf(wordsNewerCopy, strings.Join(owners, " or "))
	}
	return text
}
