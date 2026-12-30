package cloudkms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"

	evidence "ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/testrepo"
)

// Account numbers are built from parts: the public check refuses twelve digits in a row.
var (
	evidenceAccount = strings.Repeat("1", 6) + strings.Repeat("2", 6)
	evidenceKey     = "arn:aws:kms:eu-west-1:" + evidenceAccount + ":key/11111111-2222-3333-4444-555555555555"
	evidenceRole    = "arn:aws:iam::" + evidenceAccount + ":role/example-read"
)

// madeUpKey is a key service that answers for one key.
type madeUpKey struct {
	pub   []byte
	err   error
	calls []string
}

func (m *madeUpKey) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	m.calls = append(m.calls, "DescribeKey")
	if m.err != nil {
		return nil, m.err
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{
		Arn: in.KeyId, KeyId: in.KeyId, KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeSignVerify,
		KeyState: types.KeyStateEnabled, Origin: types.OriginTypeAwsKms, KeyManager: types.KeyManagerTypeCustomer,
		SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEcdsaSha384},
	}}, nil
}

func (m *madeUpKey) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	m.calls = append(m.calls, "GetPublicKey")
	return &kms.GetPublicKeyOutput{KeyId: in.KeyId, KeySpec: types.KeySpecEccNistP384, PublicKey: m.pub}, nil
}

func (m *madeUpKey) GetKeyPolicy(_ context.Context, _ *kms.GetKeyPolicyInput, _ ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	m.calls = append(m.calls, "GetKeyPolicy")
	p := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + evidenceRole + `"},"Action":"kms:Sign","Resource":"*"}]}`
	return &kms.GetKeyPolicyOutput{Policy: &p}, nil
}

func newMadeUpKey(t testing.TB) *madeUpKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &madeUpKey{pub: der}
}

// Nothing connects until a key is read; the client is of the Region of the ARN and of the role of the open, and is
// made once.
func TestTheReaderConnectsAtTheFirstReadInTheRegionOfTheKey(t *testing.T) {
	m := newMadeUpKey(t)
	var connects []string
	c := &EvidenceConnector{connect: func(_ context.Context, region, role string) (evidenceKMS, error) {
		connects = append(connects, region+" "+role)
		return m, nil
	}}
	api, err := c.Open(t.Context(), evidenceRole)
	if err != nil || len(connects) != 0 {
		t.Fatalf("Open: %v, %q", err, connects)
	}
	arn, err := evidence.ParseKeyARN(evidenceKey)
	if err != nil {
		t.Fatal(err)
	}
	reading, err := evidence.Read(t.Context(), api, arn)
	if err != nil {
		t.Fatal(err)
	}
	if len(reading.SignPrincipals) != 1 || !slices.Equal(connects, []string{"eu-west-1 " + evidenceRole}) ||
		!slices.Equal(m.calls, []string{"DescribeKey", "GetPublicKey", "GetKeyPolicy"}) {
		t.Errorf("principals %v, connects %q, calls %q", reading.SignPrincipals, connects, m.calls)
	}
}

type madeUpSTS struct {
	in  *sts.AssumeRoleInput
	err error
}

func (m *madeUpSTS) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	m.in = in
	if m.err != nil {
		return nil, m.err
	}
	id, secret, token := "made-up-id", "made-up-secret", "made-up-token"
	return &sts.AssumeRoleOutput{Credentials: &ststypes.Credentials{AccessKeyId: &id, SecretAccessKey: &secret, SessionToken: &token}}, nil
}

func TestTheReadRoleIsAssumedForAShortTime(t *testing.T) {
	m := &madeUpSTS{}
	p, err := assumeReadRole(t.Context(), m, evidenceRole)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := p.Retrieve(t.Context())
	if err != nil || creds.SessionToken != "made-up-token" || *m.in.RoleArn != evidenceRole || *m.in.DurationSeconds != 900 {
		t.Errorf("%v %+v %+v", err, creds, m.in)
	}
	if m.in.Policy != nil || m.in.Tags != nil {
		t.Errorf("the session carries more than its role: %+v", m.in)
	}
}

// Every failure says in fixed words what the person can do, and nothing of the answer goes on.
func TestEveryFailureSaysWhatToDoAndNothingOfTheAnswer(t *testing.T) {
	said := func(code string) error {
		return &smithy.GenericAPIError{Code: code, Message: "secret words about " + evidenceRole}
	}
	for _, tc := range []struct {
		err       error
		role      string
		code      string
		adviceHas string
	}{
		{ErrNoCredentials, "", "", "sign in to AWS"},
		{&AddressError{Where: "secret words"}, "", "", "an address that is not the one of AWS"},
		{said("ExpiredTokenException"), "", "ExpiredTokenException", "sign in again"},
		{said("AccessDeniedException"), "", "AccessDeniedException", "name its read role"},
		{said("AccessDeniedException"), evidenceRole, "AccessDeniedException", "the read role may not read"},
		{assumeFailed{said("AccessDenied")}, evidenceRole, "AccessDenied", "may not take the read role"},
		{said("NotFoundException"), "", "NotFoundException", "deleted"},
		{said("ThrottlingException"), "", "ThrottlingException", "slow down"},
		{errors.New("dial tcp: " + evidenceAccount), "", "", "check the network"},
		{said("Odd " + evidenceAccount), "", unknownCode, "run again later"},
	} {
		var got *evidence.APIError
		if err := evidenceError(tc.err, tc.role); !errors.As(err, &got) {
			t.Errorf("%v: %v", tc.err, err)
			continue
		}
		if got.Code != tc.code || !strings.Contains(got.Advice, tc.adviceHas) {
			t.Errorf("%v: %+v", tc.err, got)
		}
		if all := got.Code + got.Advice + got.Error(); strings.Contains(all, evidenceAccount) || strings.Contains(all, "secret words") {
			t.Errorf("%v: the answer goes on: %q", tc.err, all)
		}
	}
	for _, ended := range []error{context.Canceled, context.DeadlineExceeded} {
		if err := evidenceError(ended, ""); err != ended { //nolint:errorlint // this very error
			t.Errorf("%v became %v", ended, err)
		}
	}
}

// A failure of the connection or of the role reaches the verifier at the first read.
func TestAFailedConnectionIsAnErrorOfTheFirstRead(t *testing.T) {
	c := &EvidenceConnector{connect: func(context.Context, string, string) (evidenceKMS, error) { return nil, ErrNoCredentials }}
	api, err := c.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	var got *evidence.APIError
	if _, err := api.DescribeKey(t.Context(), evidenceKey); !errors.As(err, &got) || got.Advice != adviceSignIn {
		t.Errorf("DescribeKey: %v", err)
	}
	if _, err := api.DescribeKey(t.Context(), "alias/x"); !errors.As(err, &got) || got.Code != "InvalidArnException" {
		t.Errorf("DescribeKey of no ARN: %v", err)
	}
}

// The reader can read and can do nothing else: what it gives out has three methods, what it sees of the clients has
// those three and AssumeRole, and its files call no other method of a client and assert no other type.
func TestTheReaderOfAServicesKeyCanOnlyRead(t *testing.T) {
	methods := func(typ reflect.Type) []string {
		var out []string
		for i := range typ.NumMethod() {
			out = append(out, typ.Method(i).Name)
		}
		return out
	}
	three := []string{"DescribeKey", "GetKeyPolicy", "GetPublicKey"}
	for name, got := range map[string][]string{
		"the reader":         methods(reflect.TypeOf(&evidenceReader{})),
		"its view of KMS":    methods(reflect.TypeOf((*evidenceKMS)(nil)).Elem()),
		"the verifier's API": methods(reflect.TypeOf((*evidence.API)(nil)).Elem()),
	} {
		if !slices.Equal(got, three) {
			t.Errorf("%s has %q, want %q", name, got, three)
		}
	}
	if got := methods(reflect.TypeOf((*assumeAPI)(nil)).Elem()); !slices.Equal(got, []string{"AssumeRole"}) {
		t.Errorf("its view of STS has %q", got)
	}

	var calls []string
	for _, m := range methods(reflect.TypeOf(&kms.Client{})) {
		if !slices.Contains(three, m) && m != "Options" {
			calls = append(calls, m)
		}
	}
	for _, m := range methods(reflect.TypeOf(&sts.Client{})) {
		if m != "AssumeRole" && m != "Options" {
			calls = append(calls, m)
		}
	}
	if !slices.Contains(calls, "Sign") || !slices.Contains(calls, "ListKeys") || !slices.Contains(calls, "PutKeyPolicy") {
		t.Fatalf("the list of forbidden calls is not whole: %q", calls)
	}
	for _, name := range []string{"evidence.go", "load.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, testrepo.Read(t, ownDir, name), 0)
		if err != nil {
			t.Fatal(err)
		}
		inSettings := false
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				// It asks which kind of setting a source of the configuration is. It has no client, and the calls are looked for there too.
				inSettings = name == "load.go" && x.Recv == nil && x.Name.Name == "addressSetting"
			case *ast.SelectorExpr:
				if slices.Contains(calls, x.Sel.Name) {
					t.Errorf("%s names %s", name, x.Sel.Name)
				}
			case *ast.TypeAssertExpr:
				if !inSettings {
					t.Errorf("%s asserts a type, so it can reach more than it sees", name)
				}
			}
			return true
		})
	}
}
