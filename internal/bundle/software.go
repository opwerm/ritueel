package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/wanted"
)

// TemplateSoftware is the template of the starter files of a key for software, the GPG key that signs the releases of a project or a company: the
// settings with a name and a release address, and an OpenPGP root file with the published key and its standby on two root cards.
const TemplateSoftware = "software"

// The starter files of a key for software. The name and the address are examples that the check across the files refuses.
const (
	softwareRootText = `# The GPG key of your software. ritueel makes each of its two main keys on a root card of its own.
version: 1
kind: openpgp
%s# revocation_reasons: [retired]  # more reasons to keep ready; compromised and superseded are always made
keys:
  # B is the key that you publish, and C is its standby, kept in another place.
  # Write release_address of ritueel.yaml in user_ids of both keys, the same way.
  # Each card needs a file: want/cards/root-a.yaml and want/cards/root-b.yaml, with the lines version: 1,
  # serial: "the serial number of the card", kind: %s and applications: [piv].
  - {label: B, role: published, card: root-a, replaces: none, user_ids: [release@example.org]}
  - {label: C, role: standby, card: root-b, user_ids: [release@example.org]}
`
	softwareTestLine = "test: true                       # a TEST key: rehearsal cards only; set at birth, never changed\n"
)

// softwareStarter returns the starter files of a key for software, the root file first and ritueel.yaml last. Each is read back by package wanted, and
// both together are refused for the example name and address and accepted with others in their places.
func softwareStarter(opt StarterOptions) ([]wanted.File, error) {
	testLine, cardKind, stores := "", "root", "piv"
	if opt.TestRoot {
		testLine, cardKind, stores = softwareTestLine, "rehearsal", "piv, software"
	}
	rootText, settings := fmt.Sprintf(softwareRootText, testLine, cardKind), fmt.Sprintf(settingsText, stores)
	read := func(rootText, settings string) (*wanted.Settings, []*wanted.Root, []*wanted.Card, error) {
		root, err := wanted.ParseRoot(nameOf(starterOpenPGPPath), []byte(rootText))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bundle: the starter file %s does not pass its own reader: %w", starterOpenPGPPath, err)
		}
		s, err := wanted.ParseSettings(wanted.SettingsPath, []byte(settings))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("bundle: the starter file %s does not pass its own reader: %w", wanted.SettingsPath, err)
		}
		var cards []*wanted.Card
		for i, k := range root.Keys() {
			card, err := wanted.ParseCard(k.Card, fmt.Appendf(nil, "version: 1\nserial: \"%d\"\nkind: %s\napplications: [piv]\n", 1000001+i, cardKind))
			if err != nil {
				return nil, nil, nil, fmt.Errorf("bundle: a card file as the starter asks for it does not pass its reader: %w", err)
			}
			cards = append(cards, card)
		}
		return s, []*wanted.Root{root}, cards, nil
	}
	s, roots, cards, err := read(rootText, settings)
	if err != nil {
		return nil, err
	}
	if wanted.CheckSoftware(s, roots, cards) == nil {
		return nil, fmt.Errorf("bundle: the starter of a software key is not refused for its example name and address")
	}
	filled := strings.NewReplacer("name: Example", "name: Stand In", "release@example.org", "stand-in@example.net")
	s, standIn, cards, err := read(filled.Replace(rootText), filled.Replace(settings))
	if err != nil {
		return nil, err
	}
	if err := wanted.CheckSoftware(s, standIn, cards); err != nil {
		return nil, fmt.Errorf("bundle: the starter files do not pass the check across them: %w", err)
	}
	if roots[0].Test != opt.TestRoot || len(roots[0].Keys()) != 2 || slices.Contains(s.Policy.Stores, "software") != opt.TestRoot ||
		!bytes.Equal(roots[0].File.Data, []byte(rootText)) {
		return nil, fmt.Errorf("bundle: the starter files of a software key are not read back as they were made")
	}
	file := func(path, text string) wanted.File {
		sum := sha256.Sum256([]byte(text))
		return wanted.File{Path: path, Data: []byte(text), SHA256: hex.EncodeToString(sum[:])}
	}
	return []wanted.File{file(starterOpenPGPPath, rootText), file(wanted.SettingsPath, settings)}, nil
}
