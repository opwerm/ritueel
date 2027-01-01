package cli

// ServerRef is one entry of Result.Servers: a key server and what it has of each key.
type ServerRef struct {
	Server string         `json:"server"`
	Keys   []ServerKeyRef `json:"keys"`
}

// ServerKeyRef is what one server has of one key, and what it did with the key when it was sent.
type ServerKeyRef struct {
	// Label and Fingerprint are of the main key.
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
	// Standby is true for a standby key that is not ended. It is sent only with --key, so not-there is no fault of the server.
	Standby bool `json:"standby,omitempty"`
	// State is same, not-there, older, waits-for-mail, has-more, no-answer or not-read.
	State string `json:"state"`
	// Lacks is what the copy lacks, and OnlyThere what only the copy has.
	Lacks     []DifferenceRef `json:"lacks,omitempty"`
	OnlyThere []DifferenceRef `json:"only_there,omitempty"`
	// Sent is taken, refused or not-known for a key that was sent, and absent otherwise.
	Sent string `json:"sent,omitempty"`
	// Mailed is true when the server said that it mails the addresses of the key.
	Mailed bool `json:"mailed,omitempty"`
}

// DifferenceRef is one difference between two copies of a key.
type DifferenceRef struct {
	// Object is main-key, subkey or user-id, and Change new, ended, longer, shorter, newer or unread.
	Object string `json:"object"`
	Change string `json:"change"`
	// Fingerprint is absent for a user ID, whose text is personal and is on standard error or in the text only.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Until is the new end of longer and shorter, and absent for no end.
	Until string `json:"until,omitempty"`
}

// GitHubRef is the member "github": what the public list of a user name has.
type GitHubRef struct {
	// List is read, not-there (GitHub has no such name), no-answer or not-read.
	List string `json:"list"`
	// Keys are there when the list was read, and OtherKeys is the number of other keys in it.
	Keys      []ServerKeyRef `json:"keys,omitempty"`
	OtherKeys int            `json:"other_keys"`
}

// FoundKeyRef is one day-to-day key that a copy has.
type FoundKeyRef struct {
	Fingerprint string `json:"fingerprint"`
	// Label is the label of the main key that signed it.
	Label string `json:"label"`
	// Group is on-a-card, place-unknown, ended or only-on-github.
	Group string `json:"group"`
	// OwnCopy is true when the public key in the bundle has it too.
	OwnCopy bool `json:"own_copy"`
	// Places are the servers that show it, and ValidAt those that show it as valid.
	Places  []string `json:"places"`
	ValidAt []string `json:"valid_at"`
	EndsAt  string   `json:"ends_at,omitempty"`
}

// EndPlanRef is the member "end_plan": what the answers about the found keys ask for. Labels are of main keys.
type EndPlanRef struct {
	End []EndingRef `json:"end"`
	// Add are the keys that the person made and their own copy lacks, Stolen the main keys that somebody else can use, and
	// Undecided the keys that are still valid and have no answer.
	Add       []string `json:"add"`
	Stolen    []string `json:"stolen"`
	Undecided []string `json:"undecided"`
}

// EndingRef is one day-to-day key to end, with superseded or compromised.
type EndingRef struct {
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"`
	Reason      string `json:"reason"`
}

// KeyserversRef is the list of key servers of this computer.
type KeyserversRef struct {
	// Own is true for the person's own list, which replaces the built-in one.
	Own     bool     `json:"own"`
	Servers []string `json:"servers"`
}
