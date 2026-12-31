package openpgp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// This file reads the copies of a public key that a key server or a public list on the network shows. The bytes come
// from strangers. Nothing here gives a key that can be adopted or signed with: a [ServedKey] is only a view, to
// compare a copy with the person's own public key. What counts in it is signed by the main key, as in every other
// reader of this package.

// ErrServed marks an answer that is not a list of public keys that the reader takes. The text never repeats a byte
// of the answer.
var ErrServed = errors.New("openpgp: the answer is not a list of public keys that can be read")

// The limits of one answer.
const (
	// MaxServedBytes is the size of one answer.
	MaxServedBytes = MaxForeignKeyBytes
	// MaxServedBlocks is the number of armour blocks in one answer: a public list may have one for each key.
	MaxServedBlocks = 64
	// maxServedKeys is the number of main keys in one answer.
	maxServedKeys = 256
)

// ServedKey is a view of one copy of a public key.
type ServedKey struct {
	// Fingerprint is the version 4 fingerprint of the main key, 40 lower-case hexadecimal digits.
	Fingerprint string
	// Revoked is true when a revocation of the main key by itself counts.
	Revoked bool
	// EndKnown is true when a signature in the copy says when the main key ends or that it does not end. A copy
	// with no user ID may say nothing. Ends is the earliest end that a signature says, and zero for no end.
	EndKnown bool
	Ends     time.Time
	// UserIDs are the user IDs that the main key signed, each once. A server may drop all of them. Their texts are
	// the bytes of the copy: whoever shows one escapes it.
	UserIDs []ForeignUserID
	// Subkeys are the subkeys that the main key bound, each once.
	Subkeys []ForeignSubkey
	// Photos is the number of user attributes (photographs) that the main key signed. Their bytes are not shown.
	Photos int
	// Unread counts the revocations that the main key claims and that the reader could not use.
	Unread int

	main  []byte            // the main key packet
	found map[string][]byte // the packets of each of Subkeys as the reader writes them, for [ServedKey.Found]
}

// servedCopy is a ServedKey between two processes of the program: with the packets too, without which no found key can be
// written for a ceremony. Whoever uses them verifies them again ([FoundSubkeysBlock]).
type servedCopy struct {
	*servedFields
	Main  []byte
	Found map[string][]byte
}

type servedFields ServedKey

// MarshalJSON implements [json.Marshaler].
func (k *ServedKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(servedCopy{(*servedFields)(k), k.main, k.found})
}

// UnmarshalJSON implements [json.Unmarshaler].
func (k *ServedKey) UnmarshalJSON(data []byte) error {
	c := servedCopy{servedFields: (*servedFields)(k)}
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	k.main, k.found = c.Main, c.Found
	return nil
}

// ServedKeys are the keys of one answer.
type ServedKeys struct {
	// Keys are the keys that were asked for and are there, by fingerprint.
	Keys map[string]*ServedKey
	// Others is the number of main keys that nobody asked for. They are not judged.
	Others int
}

// ReadServedKeys reads an answer from the network: armour blocks of public keys with nothing but blank lines around
// them. It judges the main keys whose fingerprints are in want, and counts the others. A block with no key in it is
// allowed, because a public list may say "no key" so. Any fault is an [ErrServed] and gives no key: a caller then does not know
// what the server has.
func ReadServedKeys(answer []byte, want []string) (keys *ServedKeys, err error) {
	defer recoverServed(&err, func() { keys = nil })
	if len(answer) > MaxServedBytes {
		return nil, fail(ErrServed, "it is longer than MaxServedBytes (%d bytes)", MaxServedBytes)
	}
	packets, err := readServedArmour(answer)
	if err != nil {
		return nil, err
	}
	parts, err := splitServed(packets)
	if err != nil {
		return nil, err
	}
	out := &ServedKeys{Keys: map[string]*ServedKey{}}
	for _, p := range parts {
		if !slices.Contains(want, p.fingerprint) {
			out.Others++
			continue
		}
		if out.Keys[p.fingerprint] != nil {
			return nil, fail(ErrServed, "it holds one main key twice")
		}
		k, err := judgeServed(p.packets)
		if err != nil {
			return nil, err
		}
		out.Keys[p.fingerprint] = k
	}
	return out, nil
}

// ReadPublicCopy reads the packets of one public key into the same view, for the person's own copy: so both sides of
// a comparison come from one reader.
func ReadPublicCopy(cert []byte) (key *ServedKey, err error) {
	defer recoverServed(&err, func() { key = nil })
	if len(cert) > MaxServedBytes {
		return nil, fail(ErrServed, "it is longer than MaxServedBytes (%d bytes)", MaxServedBytes)
	}
	return judgeServed(cert)
}

// recoverServed turns a panic of a parser under the hostile bytes into an error. The value of the panic is not in the
// text, because it may repeat the answer.
func recoverServed(err *error, drop func()) {
	if r := recover(); r != nil {
		drop()
		*err = fail(ErrServed, "a reader of its packets failed")
	}
}

// servedPart is one main key of an answer with all packets that follow it.
type servedPart struct {
	fingerprint string // "" for a key packet that is not version 4
	packets     []byte
}

// splitServed cuts the packets of an answer at each main key.
func splitServed(packets []byte) ([]servedPart, error) {
	var parts []servedPart
	start := -1 // where the present part starts
	for at, n := 0, 1; at < len(packets); n++ {
		if n > MaxForeignPackets {
			return nil, fail(ErrServed, "it has more than MaxForeignPackets (%d) packets", MaxForeignPackets)
		}
		tag, raw, body, _, err := splitForeignPacket(packets[at:], n)
		if err != nil {
			return nil, fail(ErrServed, "%v", err)
		}
		switch {
		case tag == tagSecretKey || tag == tagSecretSubkey:
			return nil, fail(ErrServed, "it holds a secret key packet")
		case tag == tagPublicKey:
			if len(parts) == maxServedKeys {
				return nil, fail(ErrServed, "it has more than %d main keys", maxServedKeys)
			}
			if start >= 0 {
				parts[len(parts)-1].packets = packets[start:at]
			}
			start = at
			parts = append(parts, servedPart{fingerprint: servedFingerprint(body)})
		case start < 0 && tag != tagMarker && tag != tagTrust:
			return nil, fail(ErrServed, "it does not start with a main key")
		}
		at += len(raw)
	}
	if start >= 0 {
		parts[len(parts)-1].packets = packets[start:]
	}
	return parts, nil
}

// servedFingerprint is the fingerprint of a version 4 key packet, and "" for any other.
func servedFingerprint(body []byte) string {
	if len(body) == 0 || body[0] != 4 {
		return ""
	}
	fp, err := foreignFingerprint(body)
	if err != nil {
		return ""
	}
	full, _ := fingerprintHex(fp)
	return full
}

// judgeServed judges one main key with the verifier of an adoption. It differs from [keyFromWalk] in one rule: a copy
// with no user ID is a copy, because a server may show a key without the addresses that nobody confirmed.
func judgeServed(packets []byte) (*ServedKey, error) {
	w, err := walkForeign(packets, true)
	if err != nil {
		return nil, fail(ErrServed, "%v", err)
	}
	w.mergeRepeated()
	v, err := newForeignVerifier(w)
	if err != nil {
		return nil, fail(ErrServed, "%v", err)
	}
	if n := v.countClaimed(w); n > MaxForeignClaimedSignatures {
		return nil, fail(ErrServed, "it has more than MaxForeignClaimedSignatures (%d) signatures of one main key", MaxForeignClaimedSignatures)
	}
	out := &fkOutput{}
	k := &ServedKey{Fingerprint: v.fpHex, main: w.primaryPacket, found: map[string][]byte{}}
	_, _, _, k.Unread = v.keyLevel(w, out)
	ids, _, _ := v.components(w, out)
	subs := v.subkeys(w, out)
	if v.err != nil {
		return nil, fail(ErrServed, "%v", v.err)
	}
	k.Revoked = out.revoked
	for i, u := range w.users {
		if u.attr && out.comps[i] != nil {
			k.Photos++
		}
	}
	for _, u := range ids {
		if u.Valid {
			k.UserIDs = append(k.UserIDs, u)
		}
	}
	for i, s := range subs {
		if s.InCertificate {
			k.found[s.Fingerprint] = out.subs[i]
			k.Subkeys = append(k.Subkeys, s)
			k.Unread += s.UnreadableRevocations
		}
	}
	snap := out.snapshot(w, v)
	end := snap.expiry()
	k.EndKnown, k.Ends = end.any, end.earliest
	return k, nil
}

// mergeRepeated joins the user IDs and the subkeys that appear twice, with the signatures of both. Without it a copy
// could show a subkey once as valid and once as ended, and a view that takes the first would miss the end.
func (w *fkWalk) mergeRepeated() {
	users := map[string]*fkUser{}
	w.users = slices.DeleteFunc(w.users, func(u *fkUser) bool {
		key := "u" + string(u.text)
		if u.attr {
			key = "a" + string(u.text)
		}
		first := users[key]
		if first == nil {
			users[key] = u
			return false
		}
		first.t.sigs = append(first.t.sigs, u.t.sigs...)
		return true
	})
	subs := map[string]*fkSub{}
	w.subs = slices.DeleteFunc(w.subs, func(s *fkSub) bool {
		if s.unread {
			return false
		}
		first := subs[string(s.pubBody)]
		if first == nil {
			subs[string(s.pubBody)] = s
			return false
		}
		first.t.sigs = append(first.t.sigs, s.t.sigs...)
		return true
	})
}

// readServedArmour joins the bytes of the armour blocks of an answer. It takes what the readers of this package take in
// one block, and more than one block.
func readServedArmour(answer []byte) ([]byte, error) {
	next := newLineReader(answer)
	var out []byte
	blocks := 0
	for {
		line, ok := next()
		if !ok {
			break
		}
		if len(line) == 0 {
			continue
		}
		if string(line) != armourDashes+"BEGIN "+publicArmourType+armourDashes {
			return nil, fail(ErrServed, "it holds something else than blocks of public keys")
		}
		if blocks++; blocks > MaxServedBlocks {
			return nil, fail(ErrServed, "it has more than MaxServedBlocks (%d) blocks", MaxServedBlocks)
		}
		block, err := readServedBlock(next)
		if err != nil {
			return nil, err
		}
		out = append(out, block...)
	}
	if blocks == 0 {
		return nil, fail(ErrServed, "it is empty")
	}
	return out, nil
}

// readServedBlock reads the rest of one block after its head line: header lines, a blank line, base64 lines, a CRC-24 line
// or none, and the end line.
func readServedBlock(next func() ([]byte, bool)) ([]byte, error) {
	line, ok := next()
	for headers := 0; ok && len(line) > 0; headers++ {
		if headers == maxArmourHeaders || len(line) > maxArmourHeaderLine || !bytes.Contains(line, []byte(": ")) {
			return nil, fail(ErrServed, "the header lines of a block are not of the form, or too many or too long")
		}
		line, ok = next()
	}
	enc := base64.StdEncoding.Strict()
	var text strings.Builder
	crc := ""
	for {
		line, ok = next()
		switch {
		case !ok:
			return nil, fail(ErrServed, "a block has no end line")
		case bytes.HasPrefix(line, []byte(armourDashes)):
			if string(line) != armourDashes+"END "+publicArmourType+armourDashes {
				return nil, fail(ErrServed, "a block ends with the end line of something else")
			}
			return finishServedBlock(enc, text.String(), crc)
		case crc != "" || len(line) > maxArmourLine:
			return nil, fail(ErrServed, "a line of a block is too long or stands after the checksum")
		case len(line) == 5 && line[0] == '=':
			crc = string(line[1:])
		default:
			text.Write(line)
		}
	}
}

// finishServedBlock decodes the text of a block and checks its CRC-24 when it has one.
func finishServedBlock(enc *base64.Encoding, text, crc string) ([]byte, error) {
	out, err := enc.DecodeString(text)
	if err != nil {
		return nil, fail(ErrServed, "the text of a block is not base64")
	}
	if crc == "" {
		return out, nil
	}
	sum, err := enc.DecodeString(crc)
	if err != nil || len(sum) != 3 || uint32(sum[0])<<16|uint32(sum[1])<<8|uint32(sum[2]) != crc24Of(out) {
		return nil, fail(ErrServed, "the checksum of a block is wrong")
	}
	return out, nil
}
