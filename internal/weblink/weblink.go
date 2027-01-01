// Package weblink opens a page of the web in the person's normal browser (record 0018, rule 13). A page of the app asks for
// a link by its name, and this package holds the addresses.
//
// The names are closed lists. An address that a page could write itself, or a part of one, would be a way out for whatever
// that page knows. For the same reason a name that is not on a list gives an error and no address.
package weblink

import (
	"errors"
	"slices"

	"ritueel.id/ritueel/internal/stophelp"
)

// Link is the name of a page on the web.
type Link struct {
	// Page is "guide", "learn", "help", "github", "try" or "another-card".
	Page string `json:"page"`
	// Slug is the name of a guide, or of a page of "Understand".
	Slug string `json:"slug,omitempty"`
	// Place is where the key of the goal lives: "cards", "cloud" or "file". The guides have one address for all of them, so
	// it changes nothing today.
	Place string `json:"place,omitempty"`
	// Code is a help code of [stophelp.Entries], which is a heading of the help page.
	Code string `json:"code,omitempty"`
	// Kind is a page of the settings of GitHub: "keys", "gpg" for a new GPG key, "ssh" for a new login key.
	Kind string `json:"kind,omitempty"`
}

const (
	site   = "https://ritueel.id/"
	gitHub = "https://github.com/"
)

var (
	// guides are those that the site has a page for. Other guides are files of the repository, and no page links to them.
	guides = []string{"make-a-recovery-pair", "openpgp-sign-git", "openpgp-sign-releases", "openpgp-ssh-authentication"}
	// learn are the pages of "Understand" that the app names.
	learn  = []string{"chain-private-pki"}
	places = []string{"", "cards", "cloud", "file"}
	// settings are the pages of GitHub.
	settings = map[string]string{"keys": "settings/keys", "gpg": "settings/gpg/new", "ssh": "settings/ssh/new"}
)

// ErrUnknown marks a name that is on no list.
var ErrUnknown = errors.New("weblink: there is no such link")

// Address returns the address of a link, which a page also shows as text.
func Address(l Link) (string, error) {
	switch l {
	case Link{Page: "guide", Slug: l.Slug, Place: l.Place}:
		if slices.Contains(guides, l.Slug) && slices.Contains(places, l.Place) {
			return site + "guides/" + l.Slug + "/", nil
		}
	case Link{Page: "learn", Slug: l.Slug}:
		if slices.Contains(learn, l.Slug) {
			return site + "learn/" + l.Slug + "/", nil
		}
	case Link{Page: "help", Code: l.Code}:
		if slices.ContainsFunc(stophelp.Entries(), func(e stophelp.Entry) bool { return e.Code == l.Code }) {
			return site + "help#" + l.Code, nil // Without a slash, for a person who types it. The site leads to the page.
		}
	case Link{Page: "try"}:
		return site + "try/", nil // the made-up computer, for a person without cards
	case Link{Page: "another-card"}:
		return site + "tested#another-card", nil // what a card must be able to do, and how to ask for one
	case Link{Page: "github", Kind: l.Kind}:
		if path, ok := settings[l.Kind]; ok {
			return gitHub + path, nil
		}
	}
	return "", ErrUnknown
}
