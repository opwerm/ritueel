package pki_test

import (
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/pki"
)

// A request that OpenBao v2.7.3 made on 2026-12-30, and what `bao read pki/key/ID` then showed as subject_key_id. The key
// was thrown away with the program (tools/plainrequests/record.sh).
const (
	openBaoRequest = `-----BEGIN CERTIFICATE REQUEST-----
MIIBLjCBtgIBADASMRAwDgYDVQQDEwdFeGFtcGxlMHYwEAYHKoZIzj0CAQYFK4EE
ACIDYgAEvURdwy8j/wdguGOMDOtav1zJR+jpiBqo47LoKwAzl9OIJ9xj4JvTxKGT
PfeRLQQ8OKV0xXD5xcq7OmT2wfpGT9XlSDO31XE4uW5XsxTgduZx3OGaGNjTYEO5
jI0kijD3oCUwIwYJKoZIhvcNAQkOMRYwFDASBgNVHREECzAJggdFeGFtcGxlMAoG
CCqGSM49BAMDA2cAMGQCMDAcXSeb7N7bkrCiNos49iyldksx2riy8MWvBzi+Mbom
vpYpSS45H4udXJ5RxzrUswIwP22BBDDpUsgchp035MjRRI3SdNPXTOx3O6DSjJvP
ytaOJLtkXQH6yxkw8c6q6o8j
-----END CERTIFICATE REQUEST-----
`
	openBaoShows = "24:a9:7c:01:6d:be:f7:b9:90:70:e9:e6:5d:b3:d2:9c:8e:38:90:5a"
)

// The identifier that a person compares has to be the one that the service shows, and not the shorter SHA-256 that ritueel
// writes into certificates.
func TestTheKeyIdentifierToCompareIsTheOneThatOpenBaoShows(t *testing.T) {
	r, err := pki.ParsePlainRequestFile([]byte(openBaoRequest))
	if err != nil {
		t.Fatal(err)
	}
	got, err := pki.ShownKeyIdentifier(r.PublicKey())
	if err != nil || got != openBaoShows {
		t.Errorf("%s, %v; OpenBao shows %s", got, err, openBaoShows)
	}
	if _, err := pki.ShownKeyIdentifier(&p256Key(t).PublicKey); !errors.Is(err, pki.ErrParams) {
		t.Errorf("a key on P-256: %v", err)
	}
}
