package files_test

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// Each member that only version 2 knows asks for version 2 on its own: those of a root in the cloud key service, of an added
// root key and of one that ends, of an intermediate and of a renewal that leaves a request out.
func TestEveryMemberOfVersion2AsksForIt(t *testing.T) {
	plans := map[string]files.Plan{
		"cloud_birth":            {CloudBirth: &files.CloudBirthPlan{}},
		"company_add":            {CompanyAdd: &files.CompanyAddPlan{}},
		"company_retire":         {CompanyRetire: &files.CompanyRetirePlan{}},
		"intermediate":           {Intermediate: &files.IntermediatePlan{}},
		"a certificate root":     {CompanyBirth: &files.CompanyBirthPlan{CertificateOnly: true}},
		"its renewal":            {Renewal: &files.RenewalPlan{CertificateOnly: true}},
		"a renewal in the cloud": {Renewal: &files.RenewalPlan{Cloud: &files.CloudRenewal{}}},
		"a renewal that vouches": {Renewal: &files.RenewalPlan{VouchesFor: "C"}},
		"no_earlier_key":         {MainKeyBirth: &files.MainKeyBirthPlan{NoEarlierKey: true}},
		"for_software":           {MainKeyBirth: &files.MainKeyBirthPlan{ForSoftware: true}},
		"a new pair":             {MainKeyBirth: &files.MainKeyBirthPlan{Certifier: &files.MainKeyCertifier{}, Keys: make([]files.MainKeyPlan, 2)}},
		"a replaced key's card":  {CardRevocation: &files.CardRevocationPlan{Fingerprint: "b", Published: "d", RootCard: &files.RootSigner{}}},
		"without_requests":       {WithoutRequests: []string{"mesh"}},
		"cloud_signing_key":      {CloudSigningKey: &files.CloudSigningPlan{}},
	}
	for name, p := range plans {
		if got := p.LowestVersion(); got != files.ExtendedVersion {
			t.Errorf("plan with %s: version %d", name, got)
		}
	}
	records := map[string]files.Record{
		"certificate_only":  {CertificateOnly: true},
		"no_earlier_key":    {NoEarlierKey: true},
		"for_software":      {ForSoftware: true},
		"cloud_root":        {CloudRoot: &files.CloudRoot{}},
		"an added key":      {Applied: []any{map[string]any{"change": files.ChangeAddCompanyKey, "object": "C"}}},
		"a key that ends":   {Applied: []any{map[string]any{"change": files.ChangeRetireCompanyKey, "object": "A"}}},
		"without_requests":  {WithoutRequests: []string{"mesh"}},
		"cloud_signing_key": {CloudSigningKey: &files.CloudSigningKey{}},
	}
	for name, r := range records {
		if got := r.LowestVersion(); got != files.ExtendedVersion {
			t.Errorf("record with %s: version %d", name, got)
		}
	}
	roots := map[string]files.RootJSON{
		"certificate_only": {CertificateOnly: true},
		"no_earlier_key":   {NoEarlierKey: true},
		"for_software":     {ForSoftware: true},
		"a cloud key":      {Store: files.StoreAWSKMS, StoreRef: &files.StoreRef{}},
		"an added key":     {Vouches: &files.Vouches{X509SHA256: "x"}},
	}
	for name, r := range roots {
		if got := r.LowestVersion(); got != files.ExtendedVersion {
			t.Errorf("root.json with %s: version %d", name, got)
		}
	}
}
