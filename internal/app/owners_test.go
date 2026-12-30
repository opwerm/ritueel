package app

import "testing"

func TestWithSeveralOwnersTheTitlesNameTheOwner(t *testing.T) {
	owners := func(names ...string) List[Owner] {
		out := List[Owner]{}
		for _, name := range names {
			tiles := List[KeyTile]{{ID: "main", Title: "Main key"}, {ID: "sign-a", Title: "sign-a", Named: true}}
			out = append(out, Owner{Name: name, Groups: List[KeyGroup]{{Tiles: tiles}}})
		}
		return out
	}

	one := owners("Person Example")
	nameOwners(one)
	if got := one[0].Groups[0].Tiles[0].Title; got != "Main key" {
		t.Errorf("one owner: %q", got)
	}

	two := owners("Person Example", "Other Example")
	nameOwners(two)
	for _, o := range two {
		tiles := o.Groups[0].Tiles
		if got, want := tiles[0].Title, "Main key, "+o.Name; got != want {
			t.Errorf("title %q, want %q", got, want)
		}
		if got := tiles[1].Title; got != "sign-a" {
			t.Errorf("a named key keeps its name: %q", got)
		}
	}
}
