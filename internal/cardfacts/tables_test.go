package cardfacts

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/cardview"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/keystore/port"
	"ritueel.id/ritueel/internal/owners"
)

// sources are the files of a package of this module without its tests.
func sources(t *testing.T, dir string) []*ast.File {
	t.Helper()
	names, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(dir), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, data, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		t.Fatalf("no source in %s", dir)
	}
	return out
}

// constants are the values of the exported text constants of the packages whose names match, by name.
func constants(t *testing.T, name string, dirs ...string) map[string]string {
	t.Helper()
	is := regexp.MustCompile("^" + name + "$")
	out := map[string]string{}
	for _, dir := range dirs {
		for _, f := range sources(t, dir) {
			ast.Inspect(f, func(n ast.Node) bool {
				v, ok := n.(*ast.ValueSpec)
				if !ok {
					return true
				}
				for i, id := range v.Names {
					if !is.MatchString(id.Name) || i >= len(v.Values) {
						continue
					}
					if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						text, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						out[dir+"."+id.Name] = text
					}
				}
				return true
			})
		}
	}
	return out
}

// members are the members of a document whose Go type is that of v, without those of the types below it.
func members(v any) []string {
	var out []string
	typ := reflect.TypeOf(v)
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" {
			name = f.Name // a type that is no document
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// A bundle, or a plan, that gets a new kind of key, of key store, of change or of ceremony fails here until somebody says
// in the table of doc.go what package cardfacts makes of it, writes the word into tables.go, and writes it here.
func TestTheTableKnowsEveryKind(t *testing.T) {
	const why = "it is new: read the table in doc.go, say what the input gets for it, and add it to tables.go"

	// the words of the records
	least := func(what string, got map[string]string, n int) {
		if len(got) < n {
			t.Errorf("%d %s were found, and there were %d: the constants moved", len(got), what, n)
		}
	}
	found := constants(t, "Change[A-Z].*", "ceremony/files")
	least("changes", found, 19)
	for name, word := range found {
		if changes[word] == "" {
			t.Errorf("the change %s: %s", name, why)
		}
	}
	found = constants(t, "Store[A-Z].*", "ceremony/files", "handoff")
	least("key stores", found, 7)
	for name, word := range found {
		if stores[word] == 0 {
			t.Errorf("the key store %s: %s", name, why)
		}
	}
	found = constants(t, "RequestType[A-Z].*", "ceremony/files")
	least("types of requests", found, 2)
	for name, word := range found {
		if !requestTypes[word] {
			t.Errorf("the type of a request %s: %s", name, why)
		}
	}
	found = constants(t, "Purpose[A-Z].*", "ceremony/files", "keystore/port", "cloudkms")
	least("purposes of births", found, 7)
	for name, word := range found {
		_, known := purposes[word]
		if reserved := word == port.PurposeSSHBreakGlass; known == reserved {
			t.Errorf("the purpose %s, known %v: %s", name, known, why)
		}
	}

	// the words that no exported constant has
	for _, dir := range []string{"ceremony", "cloudroot", "cli"} {
		for _, f := range sources(t, dir) {
			ast.Inspect(f, func(n ast.Node) bool {
				kv, ok := n.(*ast.KeyValueExpr)
				if !ok {
					return true
				}
				k, _ := kv.Key.(*ast.BasicLit)
				v, _ := kv.Value.(*ast.BasicLit)
				if k == nil || v == nil || k.Value != `"change"` {
					return true
				}
				if word, err := strconv.Unquote(v.Value); err != nil || changes[word] == "" {
					t.Errorf("package %s writes the change %s: %s", dir, v.Value, why)
				}
				return true
			})
		}
	}

	// the members of the documents. Each list is what package cardfacts was written for.
	for what, c := range map[string]struct {
		of   any
		know string
	}{
		// what it does is read by the packages that judge the state, and the cards of an open one by cardsOfPlan
		"plan of a ceremony": {files.Plan{}, `adoption applies arguments base_sequence bindings births card_adoption card_load card_revocation
			card_secrets_answer card_setup ceremony ceremony_time cloud_birth cloud_signing_key command company_add company_birth
			company_retire encryption_key inputs intermediate last_record_sha256 leaves_out made_at main_key_birth renewal requests
			ritueel root root_reason signatures subkey_changes touches trust_sequence version wanted without_requests`},
		"record": {files.Record{}, `advisory_review applied arguments artifacts attempt_sha256 births_sha256 card_adoption
			card_secrets_answer ceremony certificate_only closes cloud_root cloud_signing_key command confirmation declined finished_at
			for_software left_out limit_shown no_earlier_key outcome overlap_until plan_sha256 prev_record_sha256 ran_on requests
			revocations revokes root root_reason signatures signatures_sha256 slot_map_version started_at transcript_sha256
			trust_sequence version wanted without_requests`},
		"root file": {files.RootJSON{}, `adopted certificate_only created_at for_software label no_earlier_key openpgp_created
			openpgp_fingerprint removal_sha256 revocations store store_ref test version vouched_by vouches x509_spki_sha256`},
		"place of a root key": {files.StoreRef{}, `openpgp_arn row serial x509_arn`},
		"request of a record": {files.RecordRequest{}, `artifacts delegation evidence key not_run outcome plain policy proof_sha256
			request_sha256 stem store type`},
		"line of a journal of births": {files.BirthLine{}, `at label place public_key_sha256 purpose step store`},
		"load of a card":              {files.CardLoad{}, `card generation key published published_card replaces serial touch`},
		// every name of a card of a stopped plan is in planNames
		"plan that was stopped":    {owners.Plan{}, `AgreedAt Answers Bundle FoundKeys`},
		"answers of such a plan":   {guide.Answers{}, `below daily_cards goal key lost names new_place old_key place request service test`},
		"names of such a plan":     {guide.Names{}, `daily new_daily new_pair new_root root signing`},
		"found keys of such a one": {owners.FoundKeys{}, `add end label old_mail packets root_card`},
		"list":                     {owners.List{}, `Cards Owners`},
		"owner of the list":        {owners.Owner{}, `bundles folder github name`},
		// the rows of the table "What the list says of a card" in doc.go
		"card of the list": {owners.Card{}, `colour look name never_empty note serial`},
	} {
		if got, want := members(c.of), strings.Fields(c.know); !slices.Equal(got, want) {
			t.Errorf("the members of a %s are %q, and package cardfacts was written for %q: %s", what, got, want, why)
		}
	}

	// every member with a card in its name that a part of a plan can have. Those of the other documents are in it too.
	tag := regexp.MustCompile(`json:"([a-z0-9_]*(?:card|serial)[a-z0-9_]*)`)
	seen := 0
	for _, dir := range []string{"ceremony", "ceremony/files"} {
		for _, f := range sources(t, dir) {
			ast.Inspect(f, func(n ast.Node) bool {
				field, ok := n.(*ast.Field)
				if !ok || field.Tag == nil {
					return true
				}
				if m := tag.FindStringSubmatch(field.Tag.Value); m != nil {
					seen++
					if cardMembers[m[1]] == 0 {
						t.Errorf("package %s has the member %s: %s", dir, m[1], why)
					}
				}
				return true
			})
		}
	}
	if seen < 50 {
		t.Errorf("%d members with a card in the name were found: the scan reads nothing", seen)
	}
	// and the kinds of a record of a personal bundle
	kinds := 0
	for _, f := range sources(t, "personalstate") {
		ast.Inspect(f, func(n ast.Node) bool {
			if v, ok := n.(*ast.ValueSpec); ok {
				for _, id := range v.Names {
					if strings.HasPrefix(id.Name, "Kind") {
						kinds++
					}
				}
			}
			return true
		})
	}
	if kinds != knownKinds {
		t.Errorf("package personalstate has %d kinds of a record, and package cardfacts was written for %d: %s", kinds, knownKinds, why)
	}
}

// knownKinds is the number of the kinds of a record in package personalstate.
const knownKinds = 15

// A subkey that says no purpose, or that can encrypt beside another purpose, may be the key for old mail.
func TestTheRoleOfASubkey(t *testing.T) {
	for _, row := range []struct {
		can  []string
		want cardview.Role
	}{
		{nil, cardview.RoleEncryption}, {[]string{"sign", "encrypt"}, cardview.RoleEncryption}, {[]string{"sign"}, cardview.RoleSigning},
		{[]string{"authenticate"}, cardview.RoleAuthentication}, {[]string{"certify"}, cardview.RoleOther},
	} {
		if got := roleOf(row.can); got != row.want {
			t.Errorf("%q: role %d, want %d", row.can, got, row.want)
		}
	}
}

// A member that names a card and is not in the table leaves the cards of the plan untold.
func TestThePlanOfAnUnknownCeremonyNamesNoCards(t *testing.T) {
	look := func(plan any) (cardsOfPlan, error) {
		var c cardsOfPlan
		err := c.look("", plan)
		return c, err
	}
	for name, plan := range map[string]map[string]any{
		"a new member":           {"new_thing": map[string]any{"cards": []any{"day-a"}}},
		"a new serial number":    {"new_thing": []any{map[string]any{"old_serial": "1234567"}}},
		"a name that is no text": {"card_load": map[string]any{"card": []any{"day-a"}}},
		"a serial number 0":      {"card_load": map[string]any{"serial": "0"}},
		"a serial that is none":  {"card_load": map[string]any{"card_serial": "day-a"}},
	} {
		if c, err := look(plan); err == nil {
			t.Errorf("%s: %+v is accepted", name, c)
		}
	}
	c, err := look(map[string]any{
		"card_revocation": map[string]any{"card": "1111111"},
		"card_load":       map[string]any{"card": "day-a", "serial": "2222222"},
		"bindings":        map[string]any{"subkeys": []any{map[string]any{"card": "day-b"}}},
		"signatures":      []any{map[string]any{"serial": "ab"}},
	})
	slices.Sort(c.serials)
	if err != nil || !slices.Equal(c.names, []string{"day-b"}) || !slices.Equal(c.serials, []string{"1111111", "2222222"}) {
		t.Errorf("the cards are %+v, %v", c, err)
	}
}
