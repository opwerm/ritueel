package app

import (
	"slices"
	"strings"
)

// How a card looks is what the person said of it: the name of the cover on it, or their own words. It is shown beside the
// name of the card, and nothing is decided by it. The page draws the covers (ui/src/app/draw/covers.tsx) and has the same
// names as this list.

// looks are the covers that are sold, and the first shortCovers of the list also for the small USB-C card without NFC.
var looks = []string{
	"Diamond Prism", "Double Rainbow", "Purple", "Urban Camo", "Geode Blue", "Blue", "Red", "Green", "Polka Red", "Polka Blue",
	"Polka Green", "Tie Dye", "YubiDogs", "YubiCats", "Aloha Lavender", "Cyber Sunrise", "Infinite Green",
}

const shortCovers = 11

// Looks are the names of the covers that exist for a shape of card, as [Card].Shape gives it: none for a card that takes no
// cover, and all of them when the shape is not known.
func Looks(shape string) []string {
	switch shape {
	case shapeNano, shapeBio:
		return nil
	case shape5C:
		return slices.Clone(looks[:shortCovers])
	}
	return slices.Clone(looks)
}

// Label is the name of a card with how it looks, as every page says it: "root-a (Polka Green)", "root-a (in the laptop)" or
// "root-a". It is for the screen, and is written to no file.
func Label(name string, look Look) string {
	switch {
	case look.Name != "":
		return name + " (" + look.Name + ")"
	case look.Note != "":
		return name + " (" + look.Note + ")"
	}
	return name
}

// formWords are the size and the plug of a card by the words of [Card].Form.
var formWords = map[string]string{
	"a": "full size, USB-A", "a-nano": "small (Nano), USB-A", "c": "full size, USB-C", "c-nano": "small (Nano), USB-C",
	"c-lightning": "USB-C and Lightning", "a-bio": "YubiKey Bio, USB-A", "c-bio": "YubiKey Bio, USB-C",
}

// FormText is the size and the plug of a card in words, by the word of [Card].Form. "" is a form that nobody knows.
func FormText(form string) string { return formWords[form] }

// Words tell one plugged card from the others: its look, the person's own words, its size and plug, its firmware. They
// hold no digit of its number, which is for the window only, so they can go to a terminal.
func (c Card) Words() string {
	var parts []string
	for _, said := range []string{c.Look, c.Note, FormText(c.Form)} {
		if said != "" {
			parts = append(parts, said)
		}
	}
	if c.Firmware != "" {
		parts = append(parts, "firmware "+c.Firmware)
	}
	return strings.Join(parts, ", ")
}

// Label is the label of the card with the name, and the name alone for a card that the view does not know.
func (v View) Label(name string) string {
	if i := slices.IndexFunc(v.Cards, func(c Card) bool { return c.Name == name }); i >= 0 {
		return Label(name, Look{Name: v.Cards[i].Look, Note: v.Cards[i].Note})
	}
	return name
}
