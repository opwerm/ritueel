package files_test

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/strictjson"
)

const testRequest = `{"card":"root-a","generation":1,"name":"copy-a","serial":"123","type":"card-secrets-request","version":1}`

func testSecretsRequest() files.CardSecretsRequest {
	return files.CardSecretsRequest{Name: "copy-a", Card: "root-a", Serial: "123", Generation: 1}
}

func TestACardSecretsRequestIsWrittenAndReadAgain(t *testing.T) {
	data, err := testSecretsRequest().Marshal()
	if err != nil || string(data) != testRequest {
		t.Fatalf("%v: %s", err, data)
	}
	r, err := files.ReadCardSecretsRequest("copy-a", data)
	if err != nil || r != testSecretsRequest() {
		t.Fatalf("%v: %+v", err, r)
	}
	request, answer, err := files.CardSecretsRequestPaths("copy-a")
	if err != nil || request != "requests/copy-a/copy-a.card-secrets.json" || answer != "requests/copy-a/copy-a.card-secrets.age" {
		t.Fatalf("%v: %s %s", err, request, answer)
	}
	for _, name := range []string{"", "..", "a/b", "-a", "A"} {
		if _, _, err := files.CardSecretsRequestPaths(name); err == nil {
			t.Errorf("a path for the name %q", name)
		}
	}
}

func TestACardSecretsRequestThatIsNotExactlyOfTheFormIsRefused(t *testing.T) {
	const marker = "zzsecretzz"
	with := func(old, new string) string {
		s := strings.Replace(testRequest, old, new, 1)
		if s == testRequest {
			t.Fatalf("%q is not in the request", old)
		}
		return s
	}
	for what, data := range map[string]string{
		"an extra member":        with(`,"serial"`, `,"puk":"`+marker+`","serial"`),
		"a member called secret": with(`,"serial"`, `,"`+marker+`":1,"serial"`),
		"a repeated member":      with(`,"name"`, `,"generation":1,"name"`),
		"a second value":         testRequest + `{}`,
		"a second request":       testRequest + testRequest,
		"a line end":             testRequest + "\n",
		"a space":                with(`,"name"`, `, "name"`),
		"another order":          with(`{"card":"root-a","generation":1,`, `{"generation":1,"card":"root-a",`),
		"not JSON":               marker,
		"empty":                  "",
		"too long":               with(`root-a`, strings.Repeat("a", files.MaxCardSecretsRequestSize)),
		"no version":             with(`,"version":1`, ``),
		"another type":           with(`card-secrets-request`, marker),
		"a path in the name":     with(`"copy-a"`, `"../`+marker+`"`),
		"a path in the card":     with(`"root-a"`, `"a/`+marker+`"`),
		"no card":                with(`"card":"root-a",`, ``),
		"no serial":              with(`"serial":"123",`, ``),
		"a serial of zero":       with(`"123"`, `"0"`),
		"a serial of zeros":      with(`"123"`, `"000"`),
		"a leading zero":         with(`"123"`, `"0123"`),
		"a serial of letters":    with(`"123"`, `"`+marker+`"`),
		"a number as serial":     with(`"123"`, `123`),
		"a generation of zero":   with(`"generation":1`, `"generation":0`),
		"a generation too high":  with(`"generation":1`, `"generation":9007199254740991`),
		"null":                   with(`"123"`, `null`),
	} {
		r, err := files.ReadCardSecretsRequest("copy-a", []byte(data))
		if err == nil || r != (files.CardSecretsRequest{}) {
			t.Errorf("%s: %v, %+v", what, err, r)
			continue
		}
		var format *files.FormatError
		if !errors.Is(err, strictjson.ErrMalformed) && !errors.As(err, &format) {
			t.Errorf("%s: an error of another kind: %v", what, err)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error holds the content: %v", what, err)
		}
	}
}

func TestACardSecretsRequestOfAnotherVersionOrFolderIsRefused(t *testing.T) {
	var version *files.VersionError
	_, err := files.ReadCardSecretsRequest("copy-a", []byte(strings.Replace(testRequest, `"version":1`, `"version":2`, 1)))
	if !errors.As(err, &version) || version.Version != 2 {
		t.Errorf("another version: %v", err)
	}
	if _, err := files.ReadCardSecretsRequest("copy-b", []byte(testRequest)); err == nil {
		t.Error("a request in the folder of another name was read")
	}
}

func TestMarshalRefusesARequestThatReadWouldRefuse(t *testing.T) {
	for what, edit := range map[string]func(*files.CardSecretsRequest){
		"name":       func(r *files.CardSecretsRequest) { r.Name = "a/b" },
		"card":       func(r *files.CardSecretsRequest) { r.Card = "" },
		"serial":     func(r *files.CardSecretsRequest) { r.Serial = "0" },
		"generation": func(r *files.CardSecretsRequest) { r.Generation = 0 },
	} {
		r := testSecretsRequest()
		edit(&r)
		if data, err := r.Marshal(); err == nil || data != nil {
			t.Errorf("%s: %v, %s", what, err, data)
		}
	}
}
