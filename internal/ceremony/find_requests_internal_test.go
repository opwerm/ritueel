package ceremony

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// requestTree writes empty files and lists the requests of the folder.
func requestTree(t *testing.T, names ...string) (requestFolders, error) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	return listRequests(fsys)
}

func TestTheFoldersOfRequestsForCardSecretsAreToldApart(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	got, err := requestTree(t,
		"requests/card-secrets-b/card-secrets-b.card-secrets.json",
		"requests/card-secrets-a/card-secrets-a.card-secrets.json",
		"requests/card-secrets-a/card-secrets-a.card-secrets.age",
		"requests/acme/acme.proof.json",
		"requests/acme/acme.subkey.pgp",
		// the file of another name does not make a folder one of card secrets
		"requests/beta/card-secrets-a.card-secrets.json",
		"requests/a-file",
		"want/delegations/acme.yaml",
	)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a-file", "acme", "beta"}; !slices.Equal(got.delegations, want) {
		t.Errorf("delegations = %q, want %q", got.delegations, want)
	}
	if want := []string{"card-secrets-a", "card-secrets-b"}; !slices.Equal(got.cardSecrets, want) {
		t.Errorf("cardSecrets = %q, want %q", got.cardSecrets, want)
	}
}

func TestWithTheSwitchOffEveryFolderIsADelegationRequest(t *testing.T) {
	got, err := requestTree(t, "requests/card-secrets-a/card-secrets-a.card-secrets.json", "requests/card-secrets-a/card-secrets-a.proof.json")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.delegations, []string{"card-secrets-a"}) || got.cardSecrets != nil {
		t.Errorf("%+v", got)
	}
}

func TestAFolderThatIsBothRequestsIsRefused(t *testing.T) {
	t.Cleanup(wanted.SetCardBornKeys(true))
	const request = "requests/x/x.card-secrets.json"
	for name, other := range map[string]string{
		"a proof":                       "requests/x/x.proof.json",
		"a certificate request":         "requests/x/x.csr.pem",
		"a subkey":                      "requests/x/x.subkey.pgp",
		"an SSH key":                    "requests/x/x.sshca.pub",
		"an SSH signature":              "requests/x/x.sshca.sig",
		"a delegation of the same name": "want/delegations/x.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := requestTree(t, request, other)
			var refusal *RefusedError
			if !errors.As(err, &refusal) || !slices.Equal(refusal.Reasons, []string{ReasonRequestRefused}) {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(err.Error(), "requests/x ") || strings.Count(err.Error(), "nothing was written") != 1 {
				t.Errorf("the text %q", err)
			}
		})
	}
}
