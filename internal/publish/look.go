package publish

import (
	"context"
	"net/url"
	"strings"
	"sync"

	"ritueel.id/ritueel/internal/openpgp"
)

// State is what one server has of one key.
type State string

// The states.
const (
	// StateSame is a copy that shows all that the own copy shows.
	StateSame State = "same"
	// StateNotThere is the clear answer of the server that it does not have the key.
	StateNotThere State = "not-there"
	// StateOlder is a copy that lacks something of the own copy. A send brings it.
	StateOlder State = "older"
	// StateWaitsForMail is a copy that is up to date, and the server does not show an address of the key, because nobody
	// clicked the link in its mail yet.
	StateWaitsForMail State = "waits-for-mail"
	// StateHasMore is a copy that lacks nothing and shows something that the own copy does not have.
	StateHasMore State = "has-more"
	// StateNoAnswer is no answer, or one that says neither yes nor no. What the server has is not known.
	StateNoAnswer State = "no-answer"
	// StateNotRead is an answer with a key that the reader does not take. What the server has is not known.
	StateNotRead State = "not-read"
)

// Known reports whether the state says what the server has.
func (s State) Known() bool { return s != StateNoAnswer && s != StateNotRead }

// Seen is what one server showed of one key.
type Seen struct {
	Key   *Key
	State State
	Comparison
	// Copy is the copy, nil when there is none or it is not known.
	Copy *openpgp.ServedKey
	// Cause is why the state is not known: a text of the client or of the reader, never of the server.
	Cause error
}

// ServerSeen is what one server showed of all keys, in the order of the keys.
type ServerSeen struct {
	Server string
	Keys   []Seen
}

// Known reports whether the server said for every key what it has.
func (s ServerSeen) Known() bool {
	for _, k := range s.Keys {
		if !k.State.Known() {
			return false
		}
	}
	return len(s.Keys) > 0
}

// ToSend are the keys that a send would bring something of to the server, without those that no send takes (see [Key.IsSent]). A server that
// is not known gets nothing.
func (s ServerSeen) ToSend() []*Key {
	if !s.Known() {
		return nil
	}
	var out []*Key
	for _, k := range s.Keys {
		if k.Key.IsSent() && (k.State == StateNotThere || k.State == StateOlder) {
			out = append(out, k.Key)
		}
	}
	return out
}

// WaitsForMail reports whether an address of the active key is not shown yet.
func (s ServerSeen) WaitsForMail() bool {
	for _, k := range s.Keys {
		if k.State == StateWaitsForMail {
			return true
		}
	}
	return false
}

// Look asks each server for each key. The servers are asked at the same time, and a slow one does not hold up the others
// longer than the limit of the client. It only reads, and gives the servers in the order given.
func Look(ctx context.Context, net Network, servers []string, keys []*Key) []ServerSeen {
	out := make([]ServerSeen, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() { out[i] = lookAt(ctx, net, s, keys) })
	}
	wg.Wait()
	return out
}

// lookAt asks one server. After a question with no answer it asks nothing more: the other keys are not known either.
func lookAt(ctx context.Context, net Network, server string, keys []*Key) ServerSeen {
	seen := ServerSeen{Server: server}
	var silent error
	for _, k := range keys {
		s := Seen{Key: k, State: StateNoAnswer, Cause: silent}
		if silent == nil {
			s = lookFor(ctx, net, server, k)
			if s.State == StateNoAnswer {
				silent = s.Cause
			}
		}
		seen.Keys = append(seen.Keys, s)
	}
	return seen
}

// lookFor asks one server for one key by its whole fingerprint.
func lookFor(ctx context.Context, net Network, server string, k *Key) Seen {
	r, err := net.Do(ctx, lookup(server, k.Fingerprint))
	return judge(k, r, err, MailsAddresses(server))
}

// lookup is the question for a key by its fingerprint, in the way of the server.
func lookup(server, fingerprint string) Request {
	fp := strings.ToUpper(fingerprint)
	r := Request{Host: server, MaxBytes: openpgp.MaxServedBytes}
	if MailsAddresses(server) {
		r.Path = "/vks/v1/by-fingerprint/" + fp
		return r
	}
	r.Path = "/pks/lookup"
	r.Query = url.Values{"op": {"get"}, "options": {"mr"}, "search": {"0x" + fp}}.Encode()
	return r
}

// The answers that are read. Any other status is no answer to the question.
const (
	statusOK       = 200
	statusNotFound = 404
)

// judge turns the answer to a question for one key into what was seen.
func judge(k *Key, r *Response, err error, mails bool) Seen {
	s := Seen{Key: k, State: StateNoAnswer, Cause: err}
	switch {
	case err != nil:
		return s
	case r.Status == statusNotFound:
		return Seen{Key: k, State: StateNotThere}
	case r.Status != statusOK:
		s.Cause = ErrNoAnswer
		return s
	}
	served, err := openpgp.ReadServedKeys(r.Body, []string{k.Fingerprint})
	if err != nil {
		return Seen{Key: k, State: StateNotRead, Cause: err}
	}
	there := served.Keys[k.Fingerprint]
	if there == nil {
		// it answered with other keys, or with none: neither "here it is" nor "it is not here"
		return Seen{Key: k, State: StateNotRead, Cause: ErrNoAnswer}
	}
	return beside(k, there, mails)
}

// beside compares a copy that was read with the own one.
func beside(k *Key, there *openpgp.ServedKey, mails bool) Seen {
	s := Seen{Key: k, Copy: there, Comparison: Compare(k.Own, there, mails)}
	if !k.wantsMail() {
		s.Hidden = nil // nobody waits for a click
	}
	switch {
	case len(s.Here) > 0:
		s.State = StateOlder
	case len(s.There) > 0:
		s.State = StateHasMore
	case len(s.Hidden) > 0:
		s.State = StateWaitsForMail
	default:
		s.State = StateSame
	}
	return s
}
