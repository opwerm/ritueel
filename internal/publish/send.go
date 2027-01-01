package publish

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// Order is what one server gets.
type Order struct {
	Server string
	// Keys are sent, one after the other.
	Keys []*Key
}

// Outcome is what a server did with one key.
type Outcome struct {
	Key *Key
	// Taken is true when the server said that it took the key. That it shows the key now is only what [Sent.After] says.
	Taken bool
	// Refused is true when it said no, with its own words in Words, escaped and cut, or "" for none.
	Refused bool
	Words   string
	// Cause is why it is not known whether the server took the key.
	Cause error
	// Mailed is true when the server said that it mails the addresses of the key, and MailCause why it did not.
	Mailed    bool
	MailCause error
}

// Sent is what became of one Order.
type Sent struct {
	Server   string
	Outcomes []Outcome
	// After is what the server showed when every key of the person was read back from it.
	After ServerSeen
}

// Good reports whether the server took every key and shows each as the own copy is, a click in a mail aside. What it has of a key that no
// send takes (see [Key.IsSent]) does not count.
func (s Sent) Good() bool {
	for _, o := range s.Outcomes {
		if !o.Taken {
			return false
		}
	}
	for _, k := range s.After.Keys {
		if k.Key.IsSent() && k.State != StateSame && k.State != StateWaitsForMail && k.State != StateHasMore {
			return false
		}
	}
	return len(s.Outcomes) > 0
}

// Send sends the keys of each order and reads all keys back from each server. The caller has the one yes of the person for
// exactly these orders. The servers come one after the other, and a failure at one does not stop the others. It ends only
// when the context does, and then says for each server that is left that nothing was sent there.
func Send(ctx context.Context, net Network, orders []Order, all []*Key) []Sent {
	out := make([]Sent, 0, len(orders))
	for _, o := range orders {
		s := Sent{Server: o.Server}
		for _, k := range o.Keys {
			s.Outcomes = append(s.Outcomes, sendOne(ctx, net, o.Server, k))
		}
		s.After = lookAt(ctx, net, o.Server, all)
		out = append(out, s)
	}
	return out
}

func sendOne(ctx context.Context, net Network, server string, k *Key) Outcome {
	if err := ctx.Err(); err != nil {
		return Outcome{Key: k, Cause: err}
	}
	if MailsAddresses(server) {
		return sendToMailing(ctx, net, server, k)
	}
	r, err := net.Do(ctx, Request{
		Host: server, Path: "/pks/add", MaxBytes: maxSmallAnswer,
		Body: []byte(url.Values{"keytext": {string(k.Armour)}}.Encode()), ContentType: "application/x-www-form-urlencoded",
	})
	return outcomeOf(k, r, err)
}

// outcomeOf reads whether a server took a key from the status alone. What it wrote is only for the person.
func outcomeOf(k *Key, r *Response, err error) Outcome {
	switch {
	case err != nil:
		return Outcome{Key: k, Cause: err}
	case r.Status >= 200 && r.Status < 300:
		return Outcome{Key: k, Taken: true}
	case r.Status >= 400:
		return Outcome{Key: k, Refused: true, Words: ownWords(r)}
	}
	return Outcome{Key: k, Cause: ErrNoAnswer}
}

// uploaded is the answer of a server that mails addresses to an upload.
type uploaded struct {
	Token       string            `json:"token"`
	Fingerprint string            `json:"key_fpr"`
	Status      map[string]string `json:"status"`
}

// The states of an address in that answer that a mail can change.
const (
	addressUnpublished = "unpublished"
	addressPending     = "pending"
)

var errOtherKey = errors.New("the server answered about another key")

// sendToMailing uploads a key and, for the active key, asks for the mail to each address that is not shown yet (see
// [Key.wantsMail]).
func sendToMailing(ctx context.Context, net Network, server string, k *Key) Outcome {
	r, err := postJSON(ctx, net, server, "/vks/v1/upload", map[string]any{"keytext": string(k.Armour)})
	o := outcomeOf(k, r, err)
	if !o.Taken {
		return o
	}
	var up uploaded
	if err := json.Unmarshal(r.Body, &up); err != nil {
		return Outcome{Key: k, Cause: ErrNoAnswer}
	}
	if !strings.EqualFold(up.Fingerprint, k.Fingerprint) {
		return Outcome{Key: k, Cause: errOtherKey}
	}
	if !k.wantsMail() {
		return o
	}
	ask := []string{}
	for _, a := range k.addresses() { // only addresses of the own copy, whatever the server names
		if s := up.Status[a]; s == addressUnpublished || s == addressPending {
			ask = append(ask, a)
		}
	}
	if len(ask) == 0 {
		return o
	}
	m, err := postJSON(ctx, net, server, "/vks/v1/request-verify", map[string]any{"token": up.Token, "addresses": ask})
	switch mail := outcomeOf(k, m, err); {
	case mail.Taken:
		o.Mailed = true
	case mail.Cause != nil:
		o.MailCause = mail.Cause
	default:
		o.MailCause = errors.New("the server refused to send the mails")
	}
	return o
}

func postJSON(ctx context.Context, net Network, server, path string, body any) (*Response, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return net.Do(ctx, Request{Host: server, Path: path, Body: data, ContentType: "application/json", MaxBytes: maxSmallAnswer})
}

// Probe is what a server said when it was asked whether it can be on the list.
type Probe string

// The answers of a probe.
const (
	// ProbeShows is a server that showed the key: it is a key server.
	ProbeShows Probe = "shows"
	// ProbeNotThere is one that said that it does not have the key. A server that is no key server can say the same.
	ProbeNotThere Probe = "not-there"
	// ProbeSilent gave no answer, and ProbeOther something else than the answer of a key server.
	ProbeSilent Probe = "silent"
	ProbeOther  Probe = "other"
)

// Ask asks a server for the key before it goes on the list (record 0021, rule 8).
func Ask(ctx context.Context, net Network, server string, k *Key) (Probe, error) {
	r, err := net.Do(ctx, lookup(server, k.Fingerprint))
	if err != nil {
		return ProbeSilent, err
	}
	switch s := judge(k, r, nil, MailsAddresses(server)); s.State {
	case StateNotThere:
		return ProbeNotThere, nil
	case StateNoAnswer, StateNotRead:
		return ProbeOther, s.Cause
	}
	return ProbeShows, nil
}
