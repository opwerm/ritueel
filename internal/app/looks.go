package app

import "slices"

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

// Label is the label of the card with the name, and the name alone for a card that the view does not know.
func (v View) Label(name string) string {
	if i := slices.IndexFunc(v.Cards, func(c Card) bool { return c.Name == name }); i >= 0 {
		return Label(name, Look{Name: v.Cards[i].Look, Note: v.Cards[i].Note})
	}
	return name
}
