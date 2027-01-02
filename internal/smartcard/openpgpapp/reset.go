package openpgpapp

import (
	"errors"
	"fmt"

	"ritueel.id/ritueel/internal/smartcard/apdu"
	"ritueel.id/ritueel/internal/smartcard/tlv"
)

// The reset of the application.
//
// # The sequence, and where it comes from
//
// Spend every try of the user PIN and of the Admin PIN with a value that is not the PIN, then TERMINATE DF
// (00 E6 00 00), then ACTIVATE FILE (00 44 00 00). These were read on 1 January 2027:
//
//   - The card specification, version 3.4.1, sections 5, 7.2.16, 7.2.17 and 7.8
//     (https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.pdf). TERMINATE DF is allowed with the Admin PIN
//     verified, and always when the Admin PIN is blocked. After it only SELECT, which answers 6285, and ACTIVATE FILE
//     are there. ACTIVATE FILE needs no PIN, "can be used directly after TERMINATE DF without resetting the card", and
//     puts "DOs, Keys, PWs etc." back to their default values. In operation it is 9000 and changes nothing.
//   - The maker's library yubikit, OpenPgpSession.reset and safe_reset
//     (https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/openpgp.py, and the later
//     https://github.com/Yubico/yubikey-manager/blob/2ff558fd5d78c61653c5e05137a1c581d6d9225e/crates/yubikit/src/openpgp.rs).
//     It sends VERIFY 81 and then VERIFY 83 with eight zero bytes, as often as the counters say, then E6, then 44 with
//     nothing between them. A selection that answers 6285 or 6985 means "not activated": it sends 44 and selects again.
//   - The maker's open applet of an older product
//     (https://github.com/Yubico/ykneo-openpgp/blob/045889082ef4e0c9cab046f6793164433eb29fd8/applet/src/openpgpcard/OpenPGPApplet.java).
//     It takes E6 only when both PINs are blocked, and answers 6985 before. Switched off, it still answers 9000 to its own
//     selection (process returns at once there), and 6985 to every later command but 44. So on such a card the selection
//     does not say that the application is off, and the first read does.
//   - GnuPG, factory_reset (https://github.com/gpg/gnupg/blob/master/g10/card-util.c): the same order of commands, with 32
//     bytes 40, and a reset of the reader at the end.
//   - The maker's page on attestation (https://developers.yubico.com/PGP/Attestation.html): "The attestation key and
//     certificate will not be cleared out by a reset of the device."
//
// So the specification needs the Admin PIN alone to be blocked, and the maker's code blocks both. This layer blocks both:
// that is what has been done to real cards of this maker. In one thing it leaves the maker's order: a caller can block the
// Admin PIN first (see package daycard for the reason), and no source makes the order of the two a condition.
//
// The firmware of a YubiKey 5 is not open. What it does between the commands is assumed until a real card was asked.

// The value that spends a try: eight zero bytes, as the maker's library sends it. It is no PIN of a person: no keyboard
// types a zero byte. It is no stored hash either, which is 32 bytes or longer. It has the least length of an Admin
// PIN, so that a card that judges the length first still counts it. A card that holds just this value as a PIN takes
// it, and [ResetSession.SpendTry] then says so.
var spentValue = make([]byte, 8)

// The names of the rows that send itself needs to know.
const (
	nameTerminate = "terminate"
	nameActivate  = "activate"
)

// resetList is the list of the commands that a [ResetSession] may ever send. It holds the reads that say which card it is
// and what the application holds, and four commands that change the card. Each of the four is marked permanent, so
// that send refuses it and sendPermanent alone sends it: [ResetSession.SpendTry] sends the first two, [ResetSession.Renew]
// the others, and [ResetSession.SwitchOn] the last one alone. There is no row that takes a PIN of a person, uses a key or
// writes an object, and none that names the key that attests.
var resetList = []commandSpec{
	sameRow(nameSelectApplication),
	{
		name: "get-data", cla: 0x00, ins: 0xCA, data: noData(), readOnly: true,
		params: []uint16{
			0x004F, // application identifier
			0x006E, // application related data
			0x00C4, // PW status bytes
			0x00DE, // key information
			0x00FC, // the card's own attestation certificate (vendor)
		},
	},
	sameRow("get-public-key"),
	sameRow("get-firmware-version"),
	sameRow(nameGetResponse),
	{
		// VERIFY with P2 81 (section 7.2.2) and the one value: a try of the user PIN is spent.
		name: "spend-user-try", cla: 0x00, ins: 0x20, params: []uint16{0x0081},
		data: shaped(shape{spentValue, len(spentValue)}), changes: true, secret: true, secretParts: 1, permanent: true,
	},
	{
		// The same with P2 83: a try of the Admin PIN.
		name: "spend-admin-try", cla: 0x00, ins: 0x20, params: []uint16{0x0083},
		data: shaped(shape{spentValue, len(spentValue)}), changes: true, secret: true, secretParts: 1, permanent: true,
	},
	{
		// TERMINATE DF (section 7.2.16). It gets the longer budget: no source says how long a card takes.
		name: nameTerminate, cla: 0x00, ins: 0xE6, params: []uint16{0x0000},
		data: noData(), changes: true, mayWait: true, permanent: true,
	},
	{
		// ACTIVATE FILE (section 7.2.17).
		name: nameActivate, cla: 0x00, ins: 0x44, params: []uint16{0x0000},
		data: noData(), changes: true, mayWait: true, permanent: true,
	},
}

// sameRow is a read of the allowlist, as it is there.
func sameRow(name string) commandSpec {
	for _, r := range allowlist {
		if r.name == name && r.readOnly {
			return r
		}
	}
	panic("openpgpapp: no read with this name: " + name)
}

// switchedOff is the one answer to the selection that says in words of the specification that the application is switched
// off (section 7.2.16).
const switchedOff apdu.Status = 0x6285

// saysOff reports whether the answer to the selection is that of an application that is switched off: [switchedOff], and
// 6985, which the maker's library reads in the same way. 6985 is "conditions of use not satisfied", a word with other
// meanings too, so it counts as a guess ([ResetSession.OffByRead]). An activation that is sent to an application in
// operation changes nothing (section 7.2.17), so a card that means something else by 6985 loses nothing.
func saysOff(st apdu.Status) bool { return st == switchedOff || st == 0x6985 }

// offAtFirstRead takes the answer 6985 to the first read after a selection that succeeded, that of the application
// identifier, as "switched off": so the maker's open applet answers. No other word and no other read counts, and only the
// session of a [ResetSession] does it. The identifier needs no PIN in any state (section 5), so a card in operation has no
// reason for this answer. Should one give it all the same, the activation changes nothing on it, and
// [ResetSession.OffByRead] keeps a caller from saying that its keys are gone.
func (s *Session) offAtFirstRead(err error) {
	var refused *StatusError
	if !errors.As(err, &refused) || refused.SW != 0x6985 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renews && s.usable() == nil {
		s.selected, s.off, s.offRead = false, true, true
	}
}

var (
	// ErrSpentValueTaken marks a card that took the value of [ResetSession.SpendTry] as its PIN. No try is spent, and the
	// counter is back at its largest number.
	ErrSpentValueTaken = errors.New("openpgpapp: the card took the value that no person can type as its PIN")
	// ErrNotBlocked marks a termination while a PIN has tries left. It was not sent.
	ErrNotBlocked = errors.New("openpgpapp: a PIN has tries left, and the application is switched off only when both have none")
	// ErrSwitchedOff marks a read of an application that is switched off. Nothing was sent.
	ErrSwitchedOff = errors.New("openpgpapp: the application is switched off")
	// ErrNotOff marks a [ResetSession.SwitchOn] of an application that does not say that it is switched off. Nothing was
	// sent.
	ErrNotOff = errors.New("openpgpapp: the application does not say that it is switched off")
	// ErrOffByRead marks a [ResetSession.Renew] of an application that only answers as if it is switched off. Nothing was
	// sent: [ResetSession.SwitchOn] is the act for it.
	ErrOffByRead = errors.New("openpgpapp: the application only answers as if it is switched off")
)

// ResetSession is a session that can empty the OpenPGP application of one card, and nothing else beyond the reads. Make it
// with [OpenReset]. It decides nothing: whether a card may be emptied, and that it is the card that a person saw, is the
// caller's part (package daycard).
type ResetSession struct {
	s      *Session
	want   Serial
	answer uint16 // to the last try that was spent
}

// OpenReset is [Open] for a reset: it powers the card on, selects the application and holds the card to the serial number
// want. [Options.ReadOnly] is refused, and [Options.NeedExtended] is not looked at.
//
// A switched-off application gives no serial number. So stated is the one that another application of the same card gave,
// read through the same transport without giving the reader back between. It must be want too ([ErrWrongSerial], and the
// card got nothing). With an application that is switched off OpenReset succeeds, and [ResetSession.Off] says so.
//
// It owns the transport as Open does.
func OpenReset(t Transport, want, stated Serial, o Options) (*ResetSession, error) {
	s, err := NewSession(t, o)
	if err != nil {
		if t != nil {
			err = errors.Join(err, t.Close())
		}
		return nil, err
	}
	s.table, s.renews = resetList, true
	r := &ResetSession{s: s, want: want}
	switch {
	case o.ReadOnly:
		err = ErrBadOptions
	case want == 0 || want > maxSerial:
		err = fmt.Errorf("%w: no card was named", ErrBadSerial)
	case stated != want:
		err = fmt.Errorf("%w: another application of it says so", ErrWrongSerial)
	default:
		err = r.begin()
	}
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return r, nil
}

func (r *ResetSession) begin() error {
	r.s.mu.Lock()
	r.s.offRead = false
	r.s.mu.Unlock()
	err := r.s.begin(r.want, false)
	if r.Off() {
		return nil
	}
	return err
}

// Off reports whether the card said that the application is switched off, and nothing since then changed it.
func (r *ResetSession) Off() bool {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	return r.s.off && r.s.usable() == nil
}

// OffByRead reports whether [ResetSession.Off] rests on a guess: the card answered 6985 to the selection, or took the
// selection and answered 6985 to the first read after it. So older applets answer when they are switched off, and it is not
// proven that nothing else does: whether the keys are still there could not be read.
func (r *ResetSession) OffByRead() bool {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	return r.s.off && r.s.offRead && r.s.usable() == nil
}

// Identity is [Session.Identity]. Its serial number is checked. It is the zero value while the application has been off
// since the opening.
func (r *ResetSession) Identity() Identity { return r.s.Identity() }

// Firmware is [Session.Firmware].
func (r *ResetSession) Firmware() (Firmware, error) {
	if r.Off() {
		return Firmware{}, ErrSwitchedOff
	}
	return r.s.Firmware()
}

// PINTries is [Session.PINTries].
func (r *ResetSession) PINTries() (PINTries, error) {
	if r.Off() {
		return PINTries{}, ErrSwitchedOff
	}
	return r.s.PINTries()
}

// KeySlots is [Session.KeySlots].
func (r *ResetSession) KeySlots() ([3]KeySlot, error) {
	if r.Off() {
		return [3]KeySlot{}, ErrSwitchedOff
	}
	return r.s.KeySlots()
}

// KeyRecord is all that a card says about the key of one slot itself, for a key of any kind.
type KeyRecord struct {
	// Attributes are the algorithm attributes of the slot (C1 to C3), as the card gives them, nil when it gives none.
	Attributes []byte
	// Answer is the whole answer to the read of the public key, the object 7F49, as the card gives it. A key that was made
	// anew has another one, also under the old fingerprint and time, and whether the layer knows its algorithm or not.
	Answer []byte
	// Public is the public key when it is of an algorithm that the layer knows, and the zero value for any other, such as
	// RSA or P-256.
	Public PublicKey
}

// Key reads the key of a slot, of any kind. A slot with no key is a [*StatusError]. An answer that is not the object of
// a public key is [ErrUnexpectedData].
func (r *ResetSession) Key(slot Slot) (KeyRecord, error) {
	crt, ok := slot.template()
	if !ok {
		return KeyRecord{}, badSlot()
	}
	if r.Off() {
		return KeyRecord{}, ErrSwitchedOff
	}
	related, err := r.s.related()
	if err != nil {
		return KeyRecord{}, err
	}
	k := KeyRecord{Attributes: related.attributes[slot-SlotSignature]}
	if k.Answer, err = r.s.send(apdu.Command{INS: 0x47, P1: 0x81, Data: crt, Le: apdu.MaxShortLe}); err != nil {
		return KeyRecord{}, err
	}
	root, err := tlv.ParseOne(k.Answer)
	if err != nil || root.Tag != tagPublicKey || len(root.Children) == 0 {
		return KeyRecord{}, unexpected("the public key", "the answer is not the object of a public key")
	}
	if algorithm, known := algorithmOf(slot, k.Attributes); known {
		if k.Public, err = parsePublicKey(k.Answer, algorithm); err != nil {
			return KeyRecord{}, err
		}
	}
	return k, nil
}

// lifeCycleOperational is the status indicator byte of an application that has the commands TERMINATE DF and ACTIVATE FILE
// and is in operation (section 6): the third byte from the end of the historical bytes. 00 says that the card has no such
// commands.
const lifeCycleOperational = 0x05

// CanRenew reports whether the card says that it has the two commands of [ResetSession.Renew]. Without them a card with both
// PINs blocked would stay so for ever, so a caller asks this before the first try.
func (r *ResetSession) CanRenew() (bool, error) {
	if r.Off() {
		return false, ErrSwitchedOff
	}
	b, err := r.s.object(tagRelated)
	if err != nil {
		return false, err
	}
	root, err := tlv.ParseOne(b)
	if err != nil {
		return false, unexpected(objectRelatedData, "it cannot be read")
	}
	history, err := tlv.Find(root.Children, tagHistorical)
	if err != nil {
		return false, unexpected(objectRelatedData, "it has no historical bytes")
	}
	// A category byte 00 stands before a status indicator byte and two status bytes at the end.
	v := history.Value
	return len(v) >= 4 && v[0] == 0x00 && v[len(v)-3] == lifeCycleOperational, nil
}

// FactoryCertificate reads the card's own certificate, that of the key that attests (object FC). It is nil, without an
// error, when the card says that it has none. It is not checked.
func (r *ResetSession) FactoryCertificate() ([]byte, error) {
	if r.Off() {
		return nil, ErrSwitchedOff
	}
	der, reported, err := r.s.optional(tlv.Tag(0xFC))
	if err != nil || !reported || len(der) == 0 {
		return nil, err
	}
	return der, nil
}

// SpendTry spends one try of a PIN, [PINSignature] for the user PIN or [PINAdmin], with a value that is not the PIN. The
// last try is spent like the others: that is what it is for.
//
// Nil means that the card refused the value as a wrong PIN (6982, 63Cx) or said that the PIN is blocked (6983). It is no
// proof that the card counted: the caller reads [ResetSession.PINTries] after each call, and stops when the counter did not
// go down. [ErrSpentValueTaken] is a card that took the value. Any other answer is the [*StatusError].
func (r *ResetSession) SpendTry(ref PINRef) error {
	var p2 byte
	switch ref {
	case PINSignature:
		p2 = 0x81
	case PINAdmin:
		p2 = 0x83
	default:
		return fmt.Errorf("%w: no such PIN", ErrBadArgument)
	}
	r.s.op.Lock()
	defer r.s.op.Unlock()
	value := apdu.NewSecret(spentValue)
	defer value.Wipe()
	r.answer = 0
	_, err := r.s.sendPermanent(apdu.Command{INS: 0x20, P2: p2}.WithSecretData(value))
	var refused *StatusError
	if err == nil {
		r.answer = uint16(apdu.StatusSuccess)
		return ErrSpentValueTaken
	}
	if errors.As(err, &refused) {
		r.answer = refused.SW
	}
	err = pinError(err, "a try of the "+ref.String()+" may have been spent")
	if errors.Is(err, ErrWrongPIN) || errors.Is(err, ErrPINBlocked) {
		return nil
	}
	return err
}

// TryAnswer is the status word of the card to the last [ResetSession.SpendTry], or 0 when there was none. It is for a report
// of a trial on a real card, where the word is what nobody knows yet; no decision rests on it.
func (r *ResetSession) TryAnswer() uint16 {
	r.s.op.Lock()
	defer r.s.op.Unlock()
	return r.answer
}

// Renew switches the application off and on again, which deletes every key and every object of it for ever. When the card
// says that it is switched off already, it is only switched on. Nothing is sent between the two commands.
//
// The two counters are read first, and with a try left the error is [ErrNotBlocked] and nothing is deleted. So a
// verified Admin PIN, which the specification takes too, is no way in. With [ResetSession.OffByRead] the error is
// [ErrOffByRead].
//
// After an error that is a [*StatusError] the card answered, and [ResetSession.Off] says which of the two steps stopped.
// After a [*LostError] nobody knows: the card is opened again. After success the session has nothing selected until
// [ResetSession.Reopen].
func (r *ResetSession) Renew() error {
	r.s.op.Lock()
	defer r.s.op.Unlock()
	if r.OffByRead() {
		return ErrOffByRead
	}
	if !r.Off() {
		t, err := r.s.PINTries()
		if err != nil {
			return err
		}
		if t.User != 0 || t.Admin != 0 {
			return ErrNotBlocked
		}
		if _, err := r.s.sendPermanent(apdu.Command{INS: 0xE6}); err != nil {
			return after(err, "the application may be switched off, and its keys are then gone")
		}
	}
	_, err := r.s.sendPermanent(apdu.Command{INS: 0x44})
	return after(err, "the application is empty, or still switched off")
}

// SwitchOn switches an application on that is switched off, and does nothing else: it sends ACTIVATE FILE once, and no try of
// a PIN and no termination. In operation that command changes nothing by the specification (section 7.2.17); that a YubiKey
// holds to it is not proven. While [ResetSession.Off] is false the error is [ErrNotOff], and nothing is sent.
//
// After success the session has nothing selected until [ResetSession.Reopen], which says what the application holds.
func (r *ResetSession) SwitchOn() error {
	r.s.op.Lock()
	defer r.s.op.Unlock()
	if !r.Off() {
		return ErrNotOff
	}
	_, err := r.s.sendPermanent(apdu.Command{INS: 0x44})
	return after(err, "the application is on, or still switched off")
}

// Reopen takes the power from the card and opens it again on the same transport, which stays held: the application is
// selected, and the card is held to the same serial number. So what is read next is what the next program will see.
func (r *ResetSession) Reopen() error {
	if err := r.s.powerOff(); err != nil {
		return err
	}
	return r.begin()
}

// Close is [Session.Close].
func (r *ResetSession) Close() error { return r.s.Close() }
