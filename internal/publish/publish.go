// Package publish compares a person's public keys with the copies on key servers, sends the keys, and reads them back
// (records 0011, 0014 and 0021).
//
// It opens no card, no key file and no terminal, and it holds no network client: it asks through a [Network], which the
// program itself sets and a test replaces. The one client is in package web.
//
// Everything that a server answers is hostile. An answer has a limit in size, a copy of a key is read by the reader of
// package openpgp and counts only where the main key signed, and a server's own words are cut and escaped before they are
// kept. An answer that cannot be read is [StateNoAnswer] or [StateNotRead], never "the key is not there".
//
// What this package takes a real server to do was written from the notes in docs/research and from the published
// interfaces of the servers. No part of it was tried against a real server yet.
package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"strings"

	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
)

// Request is one question to one host. It is always asked over https, on the usual port.
type Request struct {
	// Host is a name that [ServerName] or a constant of this package gave.
	Host string
	// Path starts with a slash, and Query is encoded already.
	Path, Query string
	// Body is nil for a question that only reads. Else it is sent as ContentType.
	Body        []byte
	ContentType string
	// MaxBytes is the most bytes that an answer may have. A longer one is an error, not a cut answer.
	MaxBytes int64
}

// Response is an answer. A redirection is an answer like any other: nothing follows it.
type Response struct {
	Status      int
	ContentType string
	Body        []byte
}

// Network asks one question and gives the answer. It has a time limit of its own. An error means that there is no answer:
// no connection, no proof of the host's name, no end in time, or an answer over the limit.
type Network interface {
	Do(ctx context.Context, r Request) (*Response, error)
}

// maxWords is the most bytes of a server's own words that are kept, after they are escaped.
const maxWords = 200

// maxSmallAnswer is the limit of an answer that holds no key.
const maxSmallAnswer = 64 << 10

// Key is a public key of the person, as it is published.
type Key struct {
	// Label is the label of the main key in the bundle, and Active true for the one in use.
	Label  string
	Active bool
	// Fingerprint is the fingerprint of the main key.
	Fingerprint string
	// Armour is what is sent: the public key as text.
	Armour []byte
	// Own is the view of the person's own copy.
	Own *openpgp.ServedKey
	// Vouched is true when what is sent also has signatures of other keys, which the view does not show.
	Vouched bool
	// Standby is true for a standby key that is not ended. It is not published before it takes over (record 0008, rule 21), so a server lacks
	// nothing without it. Named is true when the person named the key: then it is sent like any other.
	Standby, Named bool
	// certificate and own are what [NewKey] got, for the publish process.
	certificate, own []byte
}

// IsSent reports whether a send takes the key. It is false for a standby key that the person did not name.
func (k *Key) IsSent() bool { return !k.Standby || k.Named }

// NewKey makes a Key from the packets of a public key. certificate is what is sent; own is the same key without the
// signatures of other keys, which is what a copy is compared with.
func NewKey(label string, active bool, certificate, own []byte) (*Key, error) {
	armour, err := openpgp.ArmourPublicKey(certificate)
	if err != nil {
		return nil, err
	}
	view, err := openpgp.ReadPublicCopy(own)
	if err != nil {
		return nil, err
	}
	return &Key{Label: label, Active: active, Fingerprint: view.Fingerprint, Armour: armour, Own: view, Vouched: !bytes.Equal(certificate, own),
		certificate: certificate, own: own}, nil
}

// wantsMail reports whether the addresses of the key are to be shown by a server that mails them. Such a server keeps one key
// for each address, and that is the active one. Another main key is found there by its fingerprint only, and so is a key
// that ended, of which the server shows no address.
func (k *Key) wantsMail() bool { return k.Active && !k.Own.Revoked }

// addresses are the mail addresses in the user IDs of the key that are not ended.
func (k *Key) addresses() []string {
	var out []string
	for _, u := range k.Own.UserIDs {
		if a := addressOf(u.Text); a != "" && !u.Revoked {
			out = append(out, a)
		}
	}
	return out
}

// addressOf is the mail address of a user ID: what stands in the angle brackets at its end, or the whole text when it is an
// address alone. It is "" when there is none.
func addressOf(userID string) string {
	a := userID
	if i := strings.LastIndex(a, "<"); i >= 0 && strings.HasSuffix(a, ">") {
		a = a[i+1 : len(a)-1]
	}
	if strings.Count(a, "@") != 1 || strings.ContainsAny(a, " <>\t\r\n") {
		return ""
	}
	return a
}

// ErrNoAnswer is the cause of [StateNoAnswer] when a server answered with something that says neither "here is the key"
// nor "it is not here".
var ErrNoAnswer = errors.New("the answer says neither that the key is there nor that it is not")

// ownWords are the words of a server for a person: the member error of a JSON answer, or a plain text. A web page has
// none. They are escaped, on one line, and cut.
func ownWords(r *Response) string {
	kind, _, _ := mime.ParseMediaType(r.ContentType)
	text := ""
	switch kind {
	case "application/json":
		var o struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(r.Body, &o) == nil {
			text = o.Error
		}
	case "text/plain":
		text = string(r.Body)
	}
	return shortWords(text)
}

// shortWords makes a text of a stranger fit to show: one line, printable ASCII, not long.
func shortWords(text string) string {
	if len(text) > 4*maxWords {
		text = text[:4*maxWords]
	}
	out := jsonset.Escape(strings.Join(strings.Fields(text), " "))
	if len(out) > maxWords {
		out = out[:maxWords] + "..."
	}
	return out
}
