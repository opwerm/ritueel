package cloudkms

import (
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
)

func TestSettingsThatSayNothingLoadNothing(t *testing.T) {
	if _, err := ConnectCeremony(t.Context(), Settings{}, ""); !errors.Is(err, ErrSettings) {
		t.Errorf("settings that say nothing give %v", err)
	}
}

// The library itself reads a configuration of this test. Whatever sends the calls somewhere else is refused, and the
// refusal says where it stands and never what the address is.
func TestAnAddressThatIsNotTheServicesOwnIsRefused(t *testing.T) {
	const evil = "https://secret-user@kms.example.net"
	for what, c := range map[string]struct {
		env     map[string]string
		profile string
		where   string // empty: accepted
	}{
		"nothing set":                    {profile: "plain"},
		"the key service":                {env: map[string]string{"AWS_ENDPOINT_URL_KMS": evil}, profile: "plain", where: "environment variable AWS_ENDPOINT_URL_KMS"},
		"the token service":              {env: map[string]string{"AWS_ENDPOINT_URL_STS": evil}, profile: "plain", where: "environment variable AWS_ENDPOINT_URL_STS"},
		"every service":                  {env: map[string]string{"AWS_ENDPOINT_URL": evil}, profile: "plain", where: "environment variable AWS_ENDPOINT_URL sends"},
		"another service":                {env: map[string]string{"AWS_ENDPOINT_URL_S3": evil}, profile: "plain"},
		"a profile":                      {profile: "redirected", where: "endpoint_url in the AWS profile redirected"},
		"a services section":             {profile: "sections", where: "endpoint_url for KMS in the services section of the AWS profile sections"},
		"a services section for STS":     {profile: "token-section", where: "endpoint_url for STS in the services section"},
		"a setting that is not followed": {env: map[string]string{"AWS_ENDPOINT_URL": evil, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}, profile: "redirected"},
	} {
		t.Run(what, func(t *testing.T) {
			for _, name := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_CA_BUNDLE"} {
				t.Setenv(name, "")
			}
			for name, value := range c.env {
				t.Setenv(name, value)
			}
			files := []string{"testdata/aws-config.ini"}
			_, err := read(t.Context(), testRegion, config.WithSharedConfigFiles(files), config.WithSharedCredentialsFiles([]string{}),
				config.WithSharedConfigProfile(c.profile))
			var address *AddressError
			switch {
			case c.where == "":
				if err != nil {
					t.Fatalf("a configuration that sends nothing away is refused: %v", err)
				}
			case !errors.As(err, &address) || !strings.Contains(err.Error(), c.where) || !strings.Contains(err.Error(), string(CodeAddress)):
				t.Errorf("the error is %v, want one that names %q", err, c.where)
			case strings.Contains(err.Error(), "example.net") || strings.Contains(err.Error(), "secret"):
				t.Errorf("the error holds the address: %v", err)
			}
		})
	}
}

func TestAProfileThatIsNotThereGivesNoCredentials(t *testing.T) {
	t.Setenv("AWS_PROFILE", "")
	_, err := read(t.Context(), testRegion, config.WithSharedConfigFiles([]string{"testdata/aws-config.ini"}),
		config.WithSharedCredentialsFiles([]string{}), config.WithSharedConfigProfile("absent"))
	if !errors.Is(err, ErrNoCredentials) {
		t.Errorf("the error is %v", err)
	}
}
