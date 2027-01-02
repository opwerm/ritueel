package cardfacts

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/wanted"
)

// boundKey is a request of a completed record with the ceremony that answered it.
type boundKey struct {
	files.RecordRequest
	in ceremonyRecord
}

// standing is what the state of a bundle says of its main and root keys, by label.
type standing struct {
	ended map[string]bool
	// live are the labels that the state says are in use, and since the days on which a key ended.
	live  map[string]bool
	since map[string]time.Time
	lost  func(serial string) bool
	// mail are the labels of the main keys that can decrypt mail themselves.
	mail map[string]bool
}

// mainKeys takes the main keys of a person or of a software project.
func (s *standing) mainKeys(list []personalstate.MainKey) {
	s.mail = map[string]bool{}
	for _, k := range list {
		s.ended[k.Label], s.live[k.Label], s.mail[k.Label] = k.Revoked, !k.Revoked, decrypts(k.OwnCertificate)
	}
}

// decrypts reports whether the main key of the certificate can have opened mail: an RSA key whose own signatures give it
// a flag for encryption, or one without flags, which other programs take for every purpose. An older signature counts too.
// A certificate that cannot be read is taken for that of such a key. ritueel makes no RSA key.
func decrypts(certificate []byte) bool {
	k, err := readCertificate(certificate)
	if err != nil {
		return true
	}
	if a := packet.PublicKeyAlgorithm(k.Primary.Algorithm.ID); a == packet.PubKeyAlgoECDSA || a == packet.PubKeyAlgoEdDSA {
		return false // keys of these kinds only sign
	}
	said := false
	for _, s := range k.KeySignatures {
		if s.KeyFlags&encrypt != 0 {
			return true
		}
		said = said || s.KeyFlags != 0
	}
	for _, u := range k.UserIDs {
		for _, s := range u.Signatures {
			certification := s.Type >= uint8(packet.SigTypeGenericCert) && s.Type <= uint8(packet.SigTypePositiveCert)
			if s.KeyFlags&encrypt != 0 || certification && s.KeyFlags == 0 {
				return true
			}
			said = said || s.KeyFlags != 0
		}
	}
	return !said
}

// encrypt are the key flags of a key that mail is encrypted to.
const encrypt = packet.KeyFlagEncryptCommunications | packet.KeyFlagEncryptStorage

func readCertificate(certificate []byte) (*openpgp.ForeignKey, error) {
	held, err := openpgp.ParseHeldDigest(files.Digest(certificate))
	if err != nil {
		return nil, err
	}
	return openpgp.ReadForeignCertificate(certificate, held)
}

// subkeyDecrypts gives for a fingerprint whether that subkey of the certificate can have opened mail: any of its bindings,
// also one that a newer binding replaced, has a flag for encryption or no flags. A subkey or a certificate that cannot
// be read is taken for one that can.
func subkeyDecrypts(certificate []byte) func(fingerprint string) bool {
	k, err := readCertificate(certificate)
	return func(fingerprint string) bool {
		if err != nil {
			return true
		}
		i := slices.IndexFunc(k.Subkeys, func(s openpgp.ForeignSubkey) bool { return s.Fingerprint == fingerprint })
		return i < 0 || slices.ContainsFunc(k.Subkeys[i].Signatures, func(s openpgp.ForeignSignature) bool {
			return s.KeyFlags&encrypt != 0 || s.Type == uint8(packet.SigTypeSubkeyBinding) && s.KeyFlags == 0
		})
	}
}

// keys gives every key of the folder, in the order of the table in the documentation of the package.
func (b *bundle) keys() {
	b.readRoots()
	b.readBound()
	var person *personalstate.State
	now := standing{ended: map[string]bool{}, live: map[string]bool{}, since: map[string]time.Time{}, lost: func(string) bool { return false }}
	if b.state != nil {
		facts, err := personalstate.ReadFacts(b.fsys, b.state)
		switch {
		case err != nil:
			b.fault("the records of the keys cannot be read: %v", err)
		case facts.Adoptions+facts.FirstBirths > 0:
			person = b.person(facts, &now)
		case len(b.roots) > 0:
			b.company(&now)
		}
	}
	b.marks(person)
	b.giveRoots(now)
	if person != nil {
		b.giveSubkeys(person)
	}
	b.giveIntermediates()
	b.births()
	b.giveOpen()
	b.rest()
	b.oldMail(person)
}

// readRoots reads the root file of every key but those that a stopped birth left: its keys are in its journal. A key that no
// record lists and no stopped birth left had its records in a history that is not here any more, as in a folder whose
// history/ is gone. The folder is then not readable, because nobody knows what else that history said.
func (b *bundle) readRoots() {
	entries, err := fsx.ReadDir(b.fsys, "roots")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		b.fault("the folder roots cannot be read: %v", err)
	}
	for _, e := range entries {
		name := "roots/" + e.Name() + "/" + files.RootJSONFile
		if fsx.HasTempPrefix(e.Name()) {
			continue
		}
		if b.state != nil && !b.done[name] {
			if b.leftByBirth(e.Name()) {
				continue
			}
			b.fault("no record of the history lists roots/%s, so a part of the history is not here", jsonset.EscapeExact(e.Name()))
		}
		data, err := fsx.ReadFile(b.fsys, name)
		var r *files.RootJSON
		if err == nil {
			r, err = files.ReadRootJSON(data)
		}
		if err == nil && r.Label != e.Name() {
			err = errors.New("it has the label of another key")
		}
		if err != nil {
			b.fault("%s cannot be read: %v", jsonset.EscapeExact(name), err)
			continue
		}
		b.roots = append(b.roots, r)
	}
}

// leftByBirth reports whether a birth that stopped left what stands below roots/<label>: a closing record lists every file
// of it, which is so for a folder without files too, or the journal of an open birth has a main or root key of the label.
func (b *bundle) leftByBirth(label string) bool {
	stray := slices.ContainsFunc(b.rootFiles, func(p string) bool {
		return (p == "roots/"+label || strings.HasPrefix(p, "roots/"+label+"/")) && !b.closed[p]
	})
	return !stray || slices.ContainsFunc(b.openBirths, func(l *files.BirthLine) bool {
		return l.Label == label && (purposes[l.Purpose] == cardview.RoleRoot || purposes[l.Purpose] == cardview.RoleMainKey)
	})
}

func (b *bundle) readBound() {
	for _, c := range b.records {
		if !c.completed() {
			continue
		}
		for _, q := range c.rec.Requests {
			if !requestTypes[q.Type] {
				b.fault("the record of history/%s holds a request of the type %+q, which this version of ritueel does not know", jsonset.EscapeExact(c.folder), q.Type)
			}
			b.bound[q.Key] = append(b.bound[q.Key], boundKey{q, c})
		}
	}
}

// person reads the state of a bundle with the main keys of a person or of a software project.
func (b *bundle) person(facts *personalstate.Facts, now *standing) *personalstate.State {
	read := personalstate.ReadFromFacts
	if len(b.walked.Unfinished) > 0 {
		read = personalstate.ReadWhileOpen
	}
	st, err := read(b.fsys, b.walked, facts)
	if err != nil {
		b.fault("the main keys cannot be read: %v", err)
		return nil
	}
	now.mainKeys(st.MainKeys)
	now.lost = st.LostCard
	b.ends(now)
	return st
}

// company reads the state of a bundle with root keys. A root that is not of a company, as a test root in a file, has no
// key that can end: all of them are in use.
func (b *bundle) company(now *standing) {
	st, err := ceremony.ReadCompanyState(b.fsys, b.state, time.Time{})
	if errors.Is(err, ceremony.ErrNotFirst) {
		for _, r := range b.roots {
			now.live[r.Label] = true
		}
		return
	}
	if err != nil {
		b.fault("the root keys cannot be read: %v", err)
		return
	}
	for _, k := range st.Revoked {
		now.ended[k.Label] = true
	}
	for _, k := range st.Retired {
		now.ended[k.Label] = true
	}
	for _, k := range st.Keys {
		now.live[k.Label] = true
	}
	b.ends(now)
}

// ends finds the day on which a key ended: the day of the newest completed record that ends it. A missing day is unknown.
func (b *bundle) ends(now *standing) {
	for _, c := range b.records {
		if !c.completed() {
			continue
		}
		label := ""
		if c.rec.Revokes != nil {
			label = c.rec.Revokes.Label
		} else if l, ok := files.CompanyRetireLabel(c.rec.Applied); ok {
			label = l
		}
		at, err := time.Parse(time.RFC3339, c.rec.FinishedAt)
		if err == nil && now.ended[label] {
			now.since[label] = at
		}
	}
}

// marks reads the two marks of a test bundle, from the completed records and from the wanted files.
func (b *bundle) marks(person *personalstate.State) {
	if person != nil {
		b.recordTest = person.Test
	} else {
		b.recordTest = len(b.roots) > 0 && !slices.ContainsFunc(b.roots, func(r *files.RootJSON) bool { return !r.Test })
	}
	roots, err := wanted.ListRoots(b.fsys)
	if err != nil {
		b.fault("the wanted files of the roots cannot be read: %v", err)
		return
	}
	b.wantedTest = len(roots) > 0 && !slices.ContainsFunc(roots, func(r *wanted.Root) bool { return !r.Test })
}

// giveRoots gives the keys of every root file.
func (b *bundle) giveRoots(now standing) {
	for _, r := range b.roots {
		k := cardview.Key{State: cardview.KeyInUse}
		switch {
		case now.ended[r.Label]:
			k.State, k.EndedOn = cardview.KeyEnded, now.since[r.Label]
		case !now.live[r.Label] && b.state != nil && b.out.Readable:
			b.fault("the history does not say whether the key %s is in use", r.Label)
		}
		serial := ""
		switch stores[r.Store] {
		case onCard:
			k.Part, k.HomesTold = cardview.PartPIV, cardview.No
			if r.StoreRef != nil && isSerial(r.StoreRef.Serial) {
				serial = r.StoreRef.Serial
				k.Homes, k.HomesTold = []cardview.Home{b.home(serial)}, cardview.Yes
				b.partner(&k, r, now)
			} else {
				b.fault("the root file of the key %s does not name its card", r.Label)
			}
		case inCloud, inFile:
			k.HomesTold = cardview.NoCard
		default:
			k.HomesTold = cardview.No
			b.fault("the key %s is in the key store %+q, which this version of ritueel does not know", r.Label, r.Store)
		}
		slots := b.slots(r)
		if r.X509SPKISHA256 != "" {
			p := b.bySum(r.X509SPKISHA256)
			if p.sum == "" {
				p.sum = r.X509SPKISHA256 // the digest alone tells the key too
				b.fault("no file holds the public key of the root key %s", r.Label)
			}
			x := k
			x.Role = cardview.RoleRoot
			b.give(x, p)
			b.attested(r, slots, 0, p.sum)
		}
		if r.OpenPGPFingerprint != "" {
			p := b.byPrint(r.OpenPGPFingerprint)
			if p.print == "" {
				p.print = r.OpenPGPFingerprint
				b.fault("no file holds the public key of the main key %s", r.Label)
			}
			x := k
			x.Role, x.OpensMail = cardview.RoleMainKey, now.mail[r.Label]
			b.give(x, p)
			b.attested(r, slots, 1, p.sum)
		}
		b.recovery(k, r, slots)
	}
}

// slots are the PIV slots of the row of the key, nil for a key that is on no card.
func (b *bundle) slots(r *files.RootJSON) []string {
	if stores[r.Store] != onCard || r.StoreRef == nil {
		return nil
	}
	return files.RootCardSlots(r.StoreRef.Row)
}

// attested holds the certificate that the card gave of a slot to the key that the records name.
func (b *bundle) attested(r *files.RootJSON, slots []string, column int, sum string) {
	if len(slots) <= column {
		return
	}
	name := "roots/" + r.Label + "/attestation/slot-" + slots[column] + ".pem"
	if !slices.ContainsFunc(b.publics, func(f *found) bool { return f.sum == sum && slices.Contains(f.paths, name) }) {
		b.fault("%s is not a certificate of the key that the records name", name)
	}
}

// recovery gives the backup recovery key of a root key, and the pair in software that stands beside the first one.
func (b *bundle) recovery(k cardview.Key, r *files.RootJSON, slots []string) {
	k.Role, k.Partner, k.PartnerName = cardview.RoleBackupRecovery, cardview.Unknown, ""
	dir := "roots/" + r.Label + "/"
	for _, f := range b.publics {
		if slices.Contains(f.paths, dir+"recovery.pub.pem") {
			b.give(k, f.public)
			b.attested(r, slots, 3, f.sum)
		}
		if slices.Contains(f.paths, files.SoftwarePairPath(r.Label)) {
			// every root key of the company has backups that this pair opens, so it does not end with one of them
			b.give(cardview.Key{Role: cardview.RoleBackupRecovery, State: cardview.KeyInUse, HomesTold: cardview.NoCard}, f.public)
		}
	}
}

// partner says whether another card holds the other key of the same root. It says No only when the root has no other key
// in use at all.
func (b *bundle) partner(k *cardview.Key, r *files.RootJSON, now standing) {
	k.Partner = cardview.No
	for _, o := range b.roots {
		if o.Label == r.Label || now.ended[o.Label] {
			continue
		}
		if k.Partner == cardview.No {
			k.Partner = cardview.Unknown
		}
		if stores[o.Store] != onCard || o.StoreRef == nil || !now.live[o.Label] || now.lost(o.StoreRef.Serial) ||
			wanted.SerialKey(o.StoreRef.Serial) == wanted.SerialKey(r.StoreRef.Serial) {
			continue
		}
		if h := b.home(o.StoreRef.Serial); k.Partner != cardview.Yes {
			k.Partner, k.PartnerName = cardview.Yes, h.Name
		}
	}
}

// giveSubkeys gives the subkeys of every main key, from its certificate in the newest completed set.
func (b *bundle) giveSubkeys(st *personalstate.State) {
	loads := b.loads(st)
	for _, m := range st.MainKeys {
		opensMail := subkeyDecrypts(m.OwnCertificate)
		for _, s := range m.Subkeys {
			p := b.byPrint(s.Fingerprint)
			if p.print == "" {
				p.print = s.Fingerprint
				b.fault("no file holds the public key of a subkey of the main key %s", m.Label)
			}
			k := cardview.Key{State: cardview.KeyInUse, Part: cardview.PartOpenPGP, Role: roleOf(s.Capabilities), OpensMail: opensMail(s.Fingerprint)}
			if s.Revoked || m.Revoked {
				k.State = cardview.KeyEnded
			}
			load, made := loads[s.Fingerprint]
			switch requests := b.bound[s.Fingerprint]; {
			case len(requests) > 0:
				k.Homes, k.HomesTold = b.homes(requests, p.sum)
			case made:
				k.Homes, k.HomesTold = load.homes, load.told
			default: // from before the take-over, or from a copy elsewhere
				k.HomesTold = cardview.No
			}
			b.give(k, p)
		}
	}
}

// roleOf is the role of a subkey. One whose binding does not say what it is for may have opened mail.
func roleOf(capabilities []string) cardview.Role {
	if len(capabilities) == 0 {
		return cardview.RoleEncryption
	}
	for _, c := range []struct {
		word string
		role cardview.Role
	}{{"encrypt", cardview.RoleEncryption}, {"sign", cardview.RoleSigning}, {"authenticate", cardview.RoleAuthentication}} {
		if slices.Contains(capabilities, c.word) {
			return c.role
		}
	}
	return cardview.RoleOther
}

// homes are the cards of a key that completed records bound or signed: what the proof of the request says, held to the
// journal of births and to the copy of the card file. A record that contradicts itself leaves the homes not told.
func (b *bundle) homes(requests []boundKey, sum string) (homes []cardview.Home, told cardview.Tri) {
	var serials []string
	add := func(serial string) {
		if key := wanted.SerialKey(serial); isSerial(serial) && !slices.Contains(serials, key) {
			serials = append(serials, key)
		}
	}
	unknown, on := false, false
	for _, q := range requests {
		born, at := b.bornAt(q.in, sum)
		card := ""
		if q.Policy != nil {
			card = q.Policy.Delegation.Card
		}
		switch where := stores[q.Store]; {
		case where == inCloud:
		case where == inFile && !born && card == "":
		case where == inFile && !born: // nothing says whether the key is on the card that the delegation names
			unknown = true
		case where == onCard || where == inFile:
			on = true
			proof, _ := q.Evidence[files.EvidenceSerial].(string)
			if !isSerial(proof) && at == "" {
				unknown = true // a card file is what the person wrote, so alone it does not prove a home
			}
			add(proof)
			add(at)
			if card == "" {
				break
			}
			serial, err := b.cardCopy(q.in.folder, q.in.rec.Wanted, card)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				b.fault("the copy of a card file in history/%s cannot be read: %v", jsonset.EscapeExact(q.in.folder), err)
				unknown = true
			}
			add(serial)
		default: // a plain request, or a store that is not known
			unknown = true
			if q.Store != "" {
				b.fault("a request holds the key store %+q, which this version of ritueel does not know", q.Store)
			}
		}
	}
	for _, s := range serials {
		homes = append(homes, b.home(s))
	}
	switch {
	case len(serials) > 1:
		b.fault("the records name more than one card for one key")
		return homes, cardview.No
	case unknown || on && len(serials) == 0:
		return homes, cardview.No
	case on:
		return homes, cardview.Yes
	}
	return nil, cardview.NoCard
}

// bornAt reports whether the ceremony made the key with the digest on a card, and on which one.
func (b *bundle) bornAt(c ceremonyRecord, sum string) (born bool, serial string) {
	if sum == "" || c.rec.BirthsSHA256 == "" {
		return false, ""
	}
	lines, err := b.journal(c.folder, c.rec.BirthsSHA256)
	if err != nil {
		return false, "" // births gives the fault
	}
	for _, l := range lines {
		if l.PublicKeySHA256 == sum && stores[l.Store] == onCard {
			return true, cardOfPlace(l)
		}
	}
	return false, ""
}

type loaded struct {
	homes []cardview.Home
	told  cardview.Tri
}

// loads are the cards of every encryption key that a ceremony made, by its fingerprint. The last completed load of a card
// since its set-up says what the card holds. Any other load, a stopped or an open one too, says only what it may hold.
func (b *bundle) loads(st *personalstate.State) map[string]loaded {
	holds, may := map[string][]string{}, map[string][]string{}
	all := st.Facts.Encryption
	for _, k := range slices.Concat(all.Replaced, all.Candidates, []*personalstate.EncryptionKey{all.Current}) {
		if k != nil {
			holds[k.Fingerprint] = nil
		}
	}
	plans := b.openPlans()
	for _, c := range b.records {
		if c.plan != nil {
			plans = append(plans, c.plan)
		}
	}
	for _, p := range plans {
		l := p.CardLoad
		if l == nil {
			continue
		}
		serial := wanted.SerialKey(l.Serial)
		may[l.Key.Fingerprint] = append(may[l.Key.Fingerprint], serial)
		if last, ok := st.Facts.LoadedOf(l.Card, l.Serial); ok {
			may[last.Key.Fingerprint] = append(may[last.Key.Fingerprint], serial)
			if !slices.Contains(holds[last.Key.Fingerprint], serial) {
				holds[last.Key.Fingerprint] = append(holds[last.Key.Fingerprint], serial)
			}
		}
	}
	out := map[string]loaded{}
	for print, serials := range holds {
		l := loaded{told: cardview.NoCard}
		for _, s := range serials {
			l.homes, l.told = append(l.homes, b.home(s)), cardview.Yes
		}
		if slices.ContainsFunc(may[print], func(s string) bool { return !slices.Contains(serials, s) }) {
			l.told = cardview.No
		}
		out[print] = l
	}
	return out
}

// giveIntermediates gives the intermediates that completed records signed. No record says that one is not used any more.
func (b *bundle) giveIntermediates() {
	for _, key := range slices.Sorted(maps.Keys(b.bound)) {
		requests := b.bound[key]
		if requests[0].Type == files.RequestTypeOpenPGPSubkey {
			continue
		}
		p := b.bySum(key)
		if p.sum == "" {
			p.sum = key
		}
		k := cardview.Key{Role: cardview.RoleOther, State: cardview.KeyInUse}
		k.Homes, k.HomesTold = b.homes(requests, p.sum)
		b.give(k, p)
	}
}

// births holds every journal of births to the keys that were given. A key of a completed ceremony must be among them. A
// key of a closed one that no completed record names was never used.
func (b *bundle) births() {
	for _, c := range b.records {
		if c.plan == nil {
			continue
		}
		sum := c.rec.BirthsSHA256
		if c.rec.Closes != nil {
			sum = c.rec.Closes.BirthsSHA256
		}
		lines, err := b.journal(c.ran(), sum)
		if err != nil {
			b.fault("the journal of births of history/%s cannot be read: %v", jsonset.EscapeExact(c.ran()), err)
		}
		for _, l := range lines {
			if purposes[l.Purpose] == 0 || l.PublicKeySHA256 == "" || b.told[l.PublicKeySHA256] {
				continue
			}
			state := cardview.KeyNeverUsed
			if c.rec.Closes == nil || err != nil || b.inDone(l.PublicKeySHA256) {
				state = cardview.KeyInUse
			}
			if c.rec.Closes == nil {
				b.fault("history/%s made a key that no file explains", jsonset.EscapeExact(c.ran()))
			}
			b.giveBorn(l, state)
		}
	}
}

// inDone reports whether a file that a completed record lists holds the key.
func (b *bundle) inDone(sum string) bool {
	return slices.ContainsFunc(b.publics, func(f *found) bool {
		return f.sum == sum && slices.ContainsFunc(f.paths, func(p string) bool { return b.done[p] })
	})
}

func (b *bundle) giveBorn(l *files.BirthLine, state cardview.KeyState) {
	k := cardview.Key{Role: purposes[l.Purpose], State: state, HomesTold: cardview.NoCard}
	if stores[l.Store] == onCard {
		k.HomesTold = cardview.No
		if serial := cardOfPlace(l); serial != "" {
			k.Homes, k.HomesTold = []cardview.Home{b.home(serial)}, cardview.Yes
		}
	}
	p := b.find(func(f *found) bool { return f.sum == l.PublicKeySHA256 && f.print != "" })
	if p.sum == "" {
		p = b.bySum(l.PublicKeySHA256)
	}
	if p.sum == "" {
		p.sum = l.PublicKeySHA256
	}
	b.give(k, p)
}

// rest gives every public key of the folder that no row of the table explained, as one in use that can be anywhere. In a
// file of a completed ceremony such a key is a fault. Elsewhere it is the key of a request that waits, or of a ceremony
// that did not finish.
func (b *bundle) rest() {
	for _, f := range b.publics {
		if f.sum != "" && b.told[f.sum] || f.print != "" && b.told[f.print] {
			continue
		}
		k := cardview.Key{Role: cardview.RoleOther, State: cardview.KeyInUse, HomesTold: cardview.No}
		if f.sum == "" {
			k.Part = cardview.PartOpenPGP // a fingerprint is compared there only
		}
		for _, p := range f.paths {
			if b.done[p] && !strings.HasPrefix(p, "requests/") {
				b.fault("%s holds a key that no record explains", jsonset.EscapeExact(p))
				break
			}
		}
		b.give(k, f.public)
	}
}

// oldMail says of every card file whether the card is an old one (record 0008, rules 19 and 26): a ceremony bound a subkey
// for it, or loaded it, under a main key that is not the published one. Without a published key only a main key that ended
// makes a card an old one. It stays unknown when the main keys cannot be read. No does not say that the card opens no old
// mail: no ceremony wrote a card from before ritueel. Package cardview refuses a card that shows such a key.
func (b *bundle) oldMail(person *personalstate.State) {
	old := func(string) cardview.Tri { return cardview.Unknown }
	tri := func(yes bool) cardview.Tri {
		if yes {
			return cardview.Yes
		}
		return cardview.No
	}
	switch {
	case person != nil && person.Published() != nil:
		old = func(serial string) cardview.Tri { return tri(person.OldCard(serial)) }
	case person != nil && slices.ContainsFunc(person.MainKeys, func(k personalstate.MainKey) bool { return k.Revoked }):
		written, err := person.WrittenCards(b.fsys)
		if err != nil {
			b.fault("the cards of the main key that ended are not known: %v", err)
			break
		}
		old = func(serial string) cardview.Tri { return tri(slices.Contains(written, serial)) }
	case person != nil:
		old = func(string) cardview.Tri { return cardview.No } // the one main key is in use
	case b.state != nil && b.out.Readable:
		old = func(string) cardview.Tri { return cardview.No } // the folder has no main key of a person
	}
	for i := range b.out.Cards {
		c := &b.out.Cards[i]
		c.OldMail, c.RecordTest, c.WantedTest = old(c.Serial), b.recordTest, b.wantedTest
	}
}

// openPlans are the plans of the open ceremonies that can be read. The others make the cards of their Stop not told.
func (b *bundle) openPlans() []*files.Plan {
	var out []*files.Plan
	for _, folder := range b.state.Unfinished {
		if p, err := b.openPlan(folder); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (b *bundle) openPlan(folder string) (*files.Plan, error) {
	data, err := fsx.ReadFile(b.fsys, "history/"+folder+"/"+files.AttemptFile)
	if err != nil {
		return nil, fmt.Errorf("the attempt cannot be read: %w", err)
	}
	attempt, err := files.ReadAttempt(data)
	if err != nil {
		return nil, err
	}
	return b.planOf(folder, attempt.PlanSHA256)
}
