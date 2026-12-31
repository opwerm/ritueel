package publish

import (
	"context"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// GitHub is the host of the public lists of GitHub.
const GitHub = "github.com"

// The pages of GitHub where a person changes the keys of their account.
const (
	GitHubKeysPage   = "https://github.com/settings/keys"
	GitHubNewKeyPage = "https://github.com/settings/gpg/new"
)

// GitHubSeen is what the public list of a user name showed.
type GitHubSeen struct {
	// Name is the name that was asked for. That it lists a key does not say whose account it is.
	Name string
	// State is "" when the list was read. Else it is [StateNoAnswer], [StateNotRead], or [StateNotThere] when GitHub has no
	// list for the name. Cause is why.
	State State
	Cause error
	// Keys is what the list has of each key of the person, and Others the number of other keys in it.
	Keys   []Seen
	Others int
}

// LookAtGitHub reads the public list of a user name (record 0021, rule 6). It signs in nowhere.
func LookAtGitHub(ctx context.Context, net Network, name string, keys []*Key) GitHubSeen {
	out := GitHubSeen{Name: name}
	r, err := net.Do(ctx, Request{Host: GitHub, Path: "/" + name + ".gpg", MaxBytes: openpgp.MaxServedBytes})
	switch {
	case err != nil:
		out.State, out.Cause = StateNoAnswer, err
		return out
	case r.Status == statusNotFound:
		out.State = StateNotThere
		return out
	case r.Status != statusOK:
		out.State, out.Cause = StateNoAnswer, ErrNoAnswer
		return out
	}
	want := make([]string, 0, len(keys))
	for _, k := range keys {
		want = append(want, k.Fingerprint)
	}
	served, err := openpgp.ReadServedKeys(r.Body, want)
	if err != nil {
		out.State, out.Cause = StateNotRead, err
		return out
	}
	out.Others = served.Others
	for _, k := range keys {
		if there := served.Keys[k.Fingerprint]; there != nil {
			out.Keys = append(out.Keys, beside(k, there, false))
		} else {
			out.Keys = append(out.Keys, Seen{Key: k, State: StateNotThere})
		}
	}
	return out
}

// Group is where a day-to-day key that was found belongs (record 0021, rule 10).
type Group string

// The groups.
const (
	// OnCard is a valid key that the bundle knows on a card or on all cards.
	OnCard Group = "on-a-card"
	// PlaceUnknown is a valid key that nobody knows the place of.
	PlaceUnknown Group = "place-unknown"
	// AlreadyEnded is a key that the main key ended, or whose end has passed.
	AlreadyEnded Group = "ended"
	// OnlyOnGitHub is a valid key that is in the list on GitHub alone.
	OnlyOnGitHub Group = "only-on-github"
)

// Found is one day-to-day key in the copies that were found, or in the own copy when a copy has it too.
type Found struct {
	Fingerprint string
	// Main is the main key that signed it. A key with no good signature of the main key is never here.
	Main  *Key
	Group Group
	// Can are its key flags, and Ends its end, zero for none.
	Can  uint8
	Ends time.Time
	// Places are the servers that show it, and ValidAt those of them whose copy shows it as valid.
	Places, ValidAt []string
	// Own is true when the own copy has it. When it has not, somebody made it whose hand is not in this bundle.
	Own bool
	// copies are the copies that show it, for [FoundBytes].
	copies []*openpgp.ServedKey
}

// copyAt is one copy with the place where it was found.
type copyAt struct {
	place string
	main  *Key
	key   *openpgp.ServedKey
}

// Sort joins the day-to-day keys of all copies and sorts them into the groups. onCard reports whether the bundle knows where a
// key is. A key is ended when any copy, the own one included, holds a good signature of the main key that ends it.
func Sort(servers []ServerSeen, github *GitHubSeen, onCard func(fingerprint string) bool, now time.Time) []Found {
	var copies []copyAt
	for _, s := range servers {
		for _, k := range s.Keys {
			if k.Copy != nil {
				copies = append(copies, copyAt{s.Server, k.Key, k.Copy})
			}
		}
	}
	if github != nil {
		for _, k := range github.Keys {
			if k.Copy != nil {
				copies = append(copies, copyAt{GitHub, k.Key, k.Copy})
			}
		}
	}
	var out []Found
	for _, c := range copies {
		for _, s := range c.key.Subkeys {
			if !slices.ContainsFunc(out, func(f Found) bool { return f.Fingerprint == s.Fingerprint && f.Main == c.main }) {
				out = append(out, join(s.Fingerprint, c.main, copies, onCard, now))
			}
		}
	}
	order := []Group{OnCard, PlaceUnknown, OnlyOnGitHub, AlreadyEnded}
	slices.SortStableFunc(out, func(a, b Found) int { return slices.Index(order, a.Group) - slices.Index(order, b.Group) })
	return out
}

// join gathers what all copies say of one day-to-day key. The newest signature gives its end.
func join(fingerprint string, main *Key, copies []copyAt, onCard func(string) bool, now time.Time) Found {
	f := Found{Fingerprint: fingerprint, Main: main}
	ended, bound := false, time.Time{}
	take := func(k *openpgp.ServedKey) (valid, there bool) {
		i := slices.IndexFunc(k.Subkeys, func(s openpgp.ForeignSubkey) bool { return s.Fingerprint == fingerprint })
		if i < 0 {
			return false, false
		}
		s := k.Subkeys[i]
		if !s.BoundAt.Before(bound) {
			bound, f.Can, f.Ends = s.BoundAt, s.Flags, s.Expires
		}
		ended = ended || s.Revoked || k.Revoked
		return !s.Revoked && !k.Revoked && (s.Expires.IsZero() || s.Expires.After(now)), true
	}
	_, f.Own = take(main.Own)
	for _, c := range copies {
		if c.main != main {
			continue
		}
		valid, there := take(c.key)
		if there {
			f.Places = append(f.Places, c.place)
			f.copies = append(f.copies, c.key)
		}
		if valid {
			f.ValidAt = append(f.ValidAt, c.place)
		}
	}
	switch {
	case ended || !f.Ends.IsZero() && !f.Ends.After(now):
		f.Group = AlreadyEnded
	case f.Own && onCard(fingerprint):
		f.Group = OnCard
	case !f.Own && !slices.ContainsFunc(f.Places, func(p string) bool { return p != GitHub }):
		f.Group = OnlyOnGitHub
	default:
		f.Group = PlaceUnknown
	}
	return f
}
