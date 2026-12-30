package publish

import (
	"errors"
	"slices"
	"strings"
)

// The two servers of the built-in list (record 0014, rule 1). A change of the list needs a record.
const (
	// OpenPGPOrg shows an address only after a click in a mail, and one key for each address.
	OpenPGPOrg = "keys.openpgp.org"
	// Ubuntu is a key server of the older kind.
	Ubuntu = "keyserver.ubuntu.com"
)

// BuiltIn is the built-in list.
func BuiltIn() []string { return []string{OpenPGPOrg, Ubuntu} }

// readOnly is the second built-in list: servers that are only read, to look for older copies, and never get a key
// (record 0021, rule 9). This is its one place. It is empty, because the record proposes such servers and names none.
var readOnly = []string{}

// ReadOnly is the second built-in list.
func ReadOnly() []string { return slices.Clone(readOnly) }

// LookingAt are the servers that a look for older copies asks: those of the list that applies, and then those of the
// second list that are not on it.
func LookingAt(l List, only []string) []string {
	out := slices.Clone(l.Servers)
	for _, s := range only {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// MailsAddresses reports whether the server mails each address of a key and shows no address before a click in that mail.
// Only the built-in one is known to. Every other server is spoken to in the way of the older kind.
func MailsAddresses(server string) bool { return server == OpenPGPOrg }

// MaxServers is the most servers of a list.
const MaxServers = 32

// maxNameLength is the longest name of a host.
const maxNameLength = 253

// ErrServerName marks a text that is not the name of a server.
var ErrServerName = errors.New("this is not the address of a key server, like keys.example.org")

// ServerName reads what a person typed as the address of a server: letters of any case, with or without https:// before it
// and slashes after it. A port, a path, a number address and a name with no dot are not taken.
func ServerName(typed string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(typed))
	for _, scheme := range []string{"https://", "hkps://", "http://", "hkp://"} {
		if rest, ok := strings.CutPrefix(name, scheme); ok {
			name = rest
			break
		}
	}
	name = strings.TrimRight(name, "/")
	if !plainHost(name) {
		return "", ErrServerName
	}
	return name, nil
}

// plainHost reports whether the name is a host name with a dot in it that is not a number address. The last part of a
// name of a host starts with a letter; a system can read "0x7f.1" as the address of this computer.
func plainHost(name string) bool {
	parts := strings.Split(name, ".")
	if last := parts[len(parts)-1]; len(name) > maxNameLength || len(parts) < 2 || last == "" || last[0] < 'a' || last[0] > 'z' {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		if strings.Trim(p, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// ErrGitHubName marks a text that is not a user name on GitHub.
var ErrGitHubName = errors.New("this is not a user name on GitHub: it has letters, digits and single hyphens, and at most 39 characters")

// GitHubName checks a user name on GitHub.
func GitHubName(typed string) (string, error) {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	if len(typed) > 39 || slices.ContainsFunc(strings.Split(typed, "-"), func(p string) bool {
		return p == "" || strings.Trim(p, letters) != ""
	}) {
		return "", ErrGitHubName
	}
	return typed, nil
}
