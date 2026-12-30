package files_test

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// memberNames adds the JSON names of all members of the type, at every depth, to names.
func memberNames(t reflect.Type, names map[string]bool, seen map[reflect.Type]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return
	}
	seen[t] = true
	for f := range t.NumField() {
		field := t.Field(f)
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "" && name != "-" {
			names[name] = true
			memberNames(field.Type, names, seen)
		}
	}
}

// Every member that the readers of a plan and of a record know stands on a page, so that no change adds one unseen. The page of the bundle and
// that of a person's key describe the members that the page of the record leaves to them.
//
// older are members of the first versions that no page names yet. The list only gets shorter: no new member goes into it.
var older = []string{"card_adoption", "certifier", "empty_slots", "expires", "gives_up", "main_key_birth", "published_card", "puk_tries",
	"revocation_files", "sealed_file"}

func TestEveryMemberOfThePlanAndTheRecordIsOnAPage(t *testing.T) {
	var text strings.Builder
	for _, name := range []string{"ceremony-record.md", "bundle.md", "personal-openpgp.md"} {
		data, err := os.ReadFile("../../../docs/reference/" + name)
		if err != nil {
			t.Fatal(err)
		}
		text.Write(data)
	}
	pages := text.String()
	for what, x := range map[string]reflect.Type{"the plan": reflect.TypeFor[files.Plan](), "the record": reflect.TypeFor[files.Record]()} {
		names := map[string]bool{}
		memberNames(x, names, map[reflect.Type]bool{})
		if len(names) < 20 || !names["version"] || !names["permitted_dns_names"] {
			t.Fatalf("the test reads only %d members of %s", len(names), what)
		}
		var missing []string
		for name := range names {
			named := strings.Contains(pages, "`"+name+"`") || strings.Contains(pages, `"`+name+`"`)
			switch known := slices.Contains(older, name); {
			case !named && !known:
				missing = append(missing, name)
			case named && known:
				t.Errorf("a page names %q now: take it out of the list", name)
			}
		}
		if slices.Sort(missing); len(missing) > 0 {
			t.Errorf("%s has members that no page names: %q", what, missing)
		}
	}
}
