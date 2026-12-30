//go:build linux

package app

import (
	"slices"
	"testing"
)

func TestTheFingerprintIsTheOneThatOpensslShows(t *testing.T) {
	t.Parallel()
	// The SHA-256 of "abc", as the standard gives it.
	const want = "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
	if got := certificatePrint("root-a", []byte("abc")); got != (CertificatePrint{Name: "root-a", Text: want}) {
		t.Errorf("got %+v", got)
	}
}

// The tick of the person removes the line of the root that it names, and no other.
func TestTheTickRemovesTheLineOfItsRoot(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	s := r.start()
	s.update(func() { s.left = List[Left]{installLeft("One"), installLeft("Two")} })
	if err := r.do(`{"do":"root-installed","root":"One"}`); err != nil {
		t.Fatal(err)
	}
	_, v := r.view(0)
	if !slices.Equal(v.Left, []Left{installLeft("Two")}) {
		t.Errorf("left: %+v", v.Left)
	}
	if err := r.do(`{"do":"root-installed","root":"One"}`); err == nil {
		t.Error("a second tick of the same line is taken")
	}
}
