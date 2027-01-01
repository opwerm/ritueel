package appcmd

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/ceremony"
)

// A fault line stands in the terminal of "ritueel app", where others may read it: it names no account of AWS, no key, no role and
// no profile. The window keeps the full names, because the person needs them to find a key.
func TestAFaultLineNamesNothingOfAWS(t *testing.T) {
	t.Parallel()
	const keyID = "mrk-0123456789abcdef0123456789abcdef"
	private := []string{"111122223333", keyID, "ritueel-admin-role", "work-profile", "jane@example.org"}
	for name, err := range map[string]error{
		"a stop that names its keys": &app.Unworded{Err: &ceremony.StoppedError{Msg: "a key is left: arn:aws:kms:eu-central-1:111122223333:key/" + keyID}},
		"a key id alone":             &app.Unworded{Err: errors.New("the key " + keyID + " of account 111122223333 is pending")},
		"a role":                     &app.Unworded{Err: errors.New("arn:aws:iam::111122223333:role/path/ritueel-admin-role is not the role")},
		"a session":                  &app.Unworded{Err: errors.New("arn:aws:sts::111122223333:assumed-role/ritueel-admin-role/jane@example.org may not sign")},
		"a profile that was asked":   &app.Unworded{Err: errors.New("no configuration; the AWS profile that was asked for is work-profile")},
		"a profile with settings":    &app.Unworded{Err: errors.New("endpoint_url in the AWS profile work-profile sends the calls elsewhere")},
		"a missing profile":          &app.Unworded{Err: errors.New("failed to get shared config profile, work-profile")},
		"a refusal of the engine":    &ceremony.RefusedError{Reasons: []string{"account 111122223333 is not yours"}},
		"a refusal of the backend":   &ceremony.BackendError{Reasons: []string{"key/" + keyID}},
	} {
		line := faultLine(err)
		for _, p := range private {
			if strings.Contains(line, p) {
				t.Errorf("%s: the line holds %q: %s", name, p, line)
			}
		}
	}
	line := faultLine(&app.Unworded{Err: errors.New("arn:aws:kms:eu-central-1:111122223333:key/" + keyID + " stays")})
	if want := "a step did not finish: arn:aws:kms:eu-central-1:account …:key … stays"; line != want {
		t.Errorf("the line %q, want %q", line, want)
	}
}
