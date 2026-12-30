package publish

import (
	"slices"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// Object is what a difference is about.
type Object string

// The objects.
const (
	MainKey Object = "main-key"
	Subkey  Object = "subkey"
	UserID  Object = "user-id"
)

// Change is what is different. Side A is the copy that has it, and side B the copy that lacks it.
type Change string

// The changes.
const (
	// New is a part that only side A has.
	New Change = "new"
	// Ended is a part that side A shows as ended for ever and side B does not.
	Ended Change = "ended"
	// Longer and Shorter are a newer signature on side A with a later or an earlier end.
	Longer  Change = "longer"
	Shorter Change = "shorter"
	// Newer is a newer signature on side A that changes no end.
	Newer Change = "newer"
	// Unread is an end on side A that this reader cannot use, so it is not known what ended.
	Unread Change = "unread"
)

// Difference is one thing that one copy says and the other does not.
type Difference struct {
	Object Object
	Change Change
	// Fingerprint is that of the subkey or the main key, and "" for a user ID.
	Fingerprint string
	// UserID is the text of the user ID as the copy has it. It is personal, and whoever shows it escapes it.
	UserID string
	// Can are the key flags of a subkey that is new.
	Can uint8
	// Until is the new end of a Longer or Shorter, and zero for no end.
	Until time.Time
}

// Comparison is a copy beside the person's own.
type Comparison struct {
	// Here is what the own copy has and the other lacks, and There the other way round. A send brings Here to the server.
	// It cannot repair There.
	Here, There []Difference
	// Hidden are the user IDs of the own copy that a server that mails addresses does not show, and that have an address.
	Hidden []string
}

// Compare compares the own copy with another. With mails set the other is of a server that shows a user ID only after a
// click in a mail: what it does not show is then in Hidden and is no difference.
func Compare(own, there *openpgp.ServedKey, mails bool) Comparison {
	c := Comparison{Here: ahead(own, there, mails), There: ahead(there, own, false)}
	if mails {
		for _, u := range own.UserIDs {
			if !u.Revoked && addressOf(u.Text) != "" && !hasUserID(there, u.Text) {
				c.Hidden = append(c.Hidden, u.Text)
			}
		}
	}
	return c
}

func hasUserID(k *openpgp.ServedKey, text string) bool {
	return slices.ContainsFunc(k.UserIDs, func(u openpgp.ForeignUserID) bool { return u.Text == text })
}

// ahead is what a has and b lacks. With skipMissing set a user ID that b does not show is no difference.
func ahead(a, b *openpgp.ServedKey, skipMissing bool) []Difference {
	var out []Difference
	if a.Revoked && !b.Revoked {
		out = append(out, Difference{Object: MainKey, Change: Ended, Fingerprint: a.Fingerprint})
	}
	if a.Unread > b.Unread {
		out = append(out, Difference{Object: MainKey, Change: Unread, Fingerprint: a.Fingerprint})
	}
	out = append(out, userIDsAhead(a, b, skipMissing)...)
	return append(out, subkeysAhead(a, b)...)
}

// userIDsAhead compares the user IDs. Their signatures also carry the end of the main key, so a newer one with another
// end is told once, as a change of the main key.
func userIDsAhead(a, b *openpgp.ServedKey, skipMissing bool) []Difference {
	var out []Difference
	var main *Difference
	for _, u := range a.UserIDs {
		i := slices.IndexFunc(b.UserIDs, func(o openpgp.ForeignUserID) bool { return o.Text == u.Text })
		if i < 0 {
			if !skipMissing && !u.Revoked {
				out = append(out, Difference{Object: UserID, Change: New, UserID: u.Text})
			}
			continue
		}
		o := b.UserIDs[i]
		if u.Revoked && !o.Revoked {
			out = append(out, Difference{Object: UserID, Change: Ended, UserID: u.Text})
			continue
		}
		if change, ok := newer(u.Created, o.Created, u.KeyExpires, o.KeyExpires); ok && (main == nil || main.Change == Newer) {
			main = &Difference{Object: MainKey, Change: change, Fingerprint: a.Fingerprint, Until: u.KeyExpires}
		}
	}
	if main != nil {
		out = append(out, *main)
	}
	return out
}

func subkeysAhead(a, b *openpgp.ServedKey) []Difference {
	var out []Difference
	for _, s := range a.Subkeys {
		i := slices.IndexFunc(b.Subkeys, func(o openpgp.ForeignSubkey) bool { return o.Fingerprint == s.Fingerprint })
		if i < 0 {
			change := New
			if s.Revoked {
				change = Ended
			}
			out = append(out, Difference{Object: Subkey, Change: change, Fingerprint: s.Fingerprint, Can: s.Flags})
			continue
		}
		o := b.Subkeys[i]
		if s.Revoked && !o.Revoked {
			out = append(out, Difference{Object: Subkey, Change: Ended, Fingerprint: s.Fingerprint})
			continue
		}
		if s.Revoked {
			continue // ended on both sides: no later signature gives it back
		}
		if change, ok := newer(s.BoundAt, o.BoundAt, s.Expires, o.Expires); ok {
			out = append(out, Difference{Object: Subkey, Change: change, Fingerprint: s.Fingerprint, Until: s.Expires})
		}
	}
	return out
}

// newer says what a signature of the time at with the end says beside an older one, and false when it is not newer.
func newer(at, otherAt, end, otherEnd time.Time) (Change, bool) {
	switch {
	case !at.After(otherAt):
		return "", false
	case end.Equal(otherEnd):
		return Newer, true
	case end.IsZero() || !otherEnd.IsZero() && end.After(otherEnd):
		return Longer, true
	}
	return Shorter, true
}
