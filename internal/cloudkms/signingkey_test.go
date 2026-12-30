package cloudkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha512"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

const signingKeyID = "0a1b2c3d-1111-2222-3333-444455556666"

// signingPolicy is the policy of a signing key: the role of the workflow reads and signs, and nobody else signs.
func signingPolicy(role string) string {
	return `{"Version":"2012-10-17","Statement":[
{"Effect":"Allow","Principal":{"AWS":"` + role + `"},"Action":["kms:DescribeKey","kms:GetPublicKey"],"Resource":"*"},
{"Effect":"Allow","Principal":{"AWS":"` + role + `"},"Action":"kms:Sign","Resource":"*",
"Condition":{"StringEquals":{"kms:SigningAlgorithm":"ECDSA_SHA_384","kms:MessageType":"DIGEST"}}}]}`
}

// signingWorld is an account with one signing key. change may change the key before it is there.
func signingWorld(change func(*kmstest.Key)) (*kmstest.World, *kmstest.Client, string, *ecdsa.PublicKey) {
	w := newWorld()
	role := roleARN(testAccount, "release-sign")
	w.Principal(role)
	k := kmstest.Key{ID: signingKeyID, Region: testRegion, Private: kmstest.NewPrivate(), Policy: signingPolicy(role)}
	if change != nil {
		change(&k)
	}
	return w, w.Client(testRegion, role), w.Add(k), &k.Private.PublicKey
}

func TestASigningKeySignsADigestWithThreeKindsOfCall(t *testing.T) {
	w, api, arn, pub := signingWorld(nil)
	k, err := OpenSigningKey(t.Context(), api, arn, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	if !pub.Equal(k.Public()) {
		t.Error("the key has another public key")
	}
	digest := sha512.Sum384([]byte("a file"))
	sig, err := k.Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Error("the signature does not verify")
	}
	calls := w.Calls()
	if len(calls) == 0 || w.Count("Sign") != 1 {
		t.Fatalf("calls %v, want one signature", calls)
	}
	for _, c := range calls {
		if !slices.Contains([]string{"DescribeKey", "GetPublicKey", "Sign"}, c.Action) || c.KeyARN != arn || c.Denied {
			t.Errorf("the call %v", c)
		}
	}
	k.Close()
	if _, err := k.Sign(nil, digest[:], crypto.SHA384); !errors.Is(err, ErrClosed) {
		t.Errorf("a closed key gives %v", err)
	}
}

func TestASigningKeyThatIsNotRightIsRefusedBeforeASignature(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*kmstest.Key)
		code   Code
	}{
		{"a key of many Regions, as a root key is", func(k *kmstest.Key) {
			k.ID, k.Kind = "mrk-"+strings.Repeat("ab", 16), types.MultiRegionKeyTypePrimary
		}, CodeMultiRegion},
		{"a replica", func(k *kmstest.Key) {
			k.ID, k.Kind = "mrk-"+strings.Repeat("ab", 16), types.MultiRegionKeyTypeReplica
		}, CodeMultiRegion},
		{"a key of many Regions whose id does not say so", func(k *kmstest.Key) { k.Kind = types.MultiRegionKeyTypePrimary }, CodeMultiRegion},
		{"a disabled key", func(k *kmstest.Key) { k.State = types.KeyStateDisabled }, CodeState},
		{"a key that waits for its deletion", func(k *kmstest.Key) { k.State = types.KeyStatePendingDeletion }, CodeState},
		{"a key of another kind", func(k *kmstest.Key) { k.Spec = types.KeySpecEccNistP521 }, CodeKeySpec},
		{"a key that agrees on keys", func(k *kmstest.Key) { k.Usage = types.KeyUsageTypeKeyAgreement }, CodeKeySpec},
		{"a key that was brought in", func(k *kmstest.Key) { k.Origin = types.OriginTypeExternal }, CodeKeySpec},
		{"a key of a module of the holder", func(k *kmstest.Key) { k.Origin = types.OriginTypeAwsCloudhsm }, CodeKeySpec},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, api, arn, pub := signingWorld(c.change)
			k, err := OpenSigningKey(t.Context(), api, arn, pub)
			if k != nil {
				t.Error("there is a key")
			}
			wantRefusal(t, err, "signing-key", c.code)
			if w.Count("Sign") != 0 {
				t.Error("it signed")
			}
		})
	}
	t.Run("another public key than the file has", func(t *testing.T) {
		_, api, arn, _ := signingWorld(nil)
		k, err := OpenSigningKey(t.Context(), api, arn, &kmstest.NewPrivate().PublicKey)
		if k != nil {
			t.Error("there is a key")
		}
		wantRefusal(t, err, "signing-key", CodeKeyMismatch)
	})
}

func TestANameThatIsNotAKeyIsRefusedWithNoCall(t *testing.T) {
	w, api, arn, pub := signingWorld(nil)
	for _, name := range []string{"", "alias/release", strings.Replace(arn, ":key/", ":alias/", 1), signingKeyID, arn + "x"} {
		if k, err := OpenSigningKey(t.Context(), api, name, pub); k != nil || !errors.Is(err, ErrKeyName) {
			t.Errorf("the name %q gives %v", name, err)
		}
	}
	for _, c := range []struct {
		ctx context.Context
		api SigningAPI
		pub *ecdsa.PublicKey
	}{{nil, api, pub}, {t.Context(), nil, pub}, {t.Context(), api, nil}} {
		if k, err := OpenSigningKey(c.ctx, c.api, arn, c.pub); k != nil || err == nil { //nolint:staticcheck // a nil context is what is refused
			t.Error("a missing part is accepted")
		}
	}
	if len(w.Calls()) != 0 {
		t.Errorf("calls %v", w.Calls())
	}
}

func TestWhatTheServiceRefusesIsSaidWithItsCallAndCode(t *testing.T) {
	digest := sha512.Sum384([]byte("a file"))
	for _, action := range []string{"DescribeKey", "GetPublicKey", "Sign"} {
		for _, code := range []string{codeDenied, codeInvalidState, ""} {
			t.Run(action+" "+code, func(t *testing.T) {
				w, api, arn, pub := signingWorld(nil)
				w.Fail(kmstest.Fault{Action: action, Code: code})
				k, err := OpenSigningKey(t.Context(), api, arn, pub)
				if action == "Sign" {
					if err != nil {
						t.Fatal(err)
					}
					defer k.Close()
					_, err = k.Sign(nil, digest[:], crypto.SHA384)
				}
				var call *CallError
				if !errors.As(err, &call) || call.Call != action || call.Code != code {
					t.Fatalf("error %v, want the call %s and the code %q", err, action, code)
				}
				if strings.Contains(err.Error(), testAccount) {
					t.Errorf("the error names the account: %v", err)
				}
				quiet(t, err)
			})
		}
	}
	t.Run("a role that may not sign", func(t *testing.T) {
		w, _, arn, pub := signingWorld(nil)
		if _, err := OpenSigningKey(t.Context(), w.Client(testRegion, stranger), arn, pub); !errors.Is(err, ErrDenied) {
			t.Errorf("error %v, want a denied call", err)
		}
	})
}

// oneAnswer changes one answer of the service.
type oneAnswer struct {
	SigningAPI
	describe func(*types.KeyMetadata)
	sign     func([]byte) []byte
}

func (o oneAnswer) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, opts ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	out, err := o.SigningAPI.DescribeKey(ctx, in, opts...)
	if err == nil && o.describe != nil {
		o.describe(out.KeyMetadata)
	}
	return out, err
}

func (o oneAnswer) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	out, err := o.SigningAPI.Sign(ctx, in, opts...)
	if err == nil && o.sign != nil {
		out.Signature = o.sign(out.Signature)
	}
	return out, err
}

func TestAnAnswerThatIsNotAboutTheKeyIsRefused(t *testing.T) {
	_, api, arn, pub := signingWorld(nil)
	_, err := OpenSigningKey(t.Context(), oneAnswer{SigningAPI: api, describe: func(m *types.KeyMetadata) { m.Arn = ptr(arn[:len(arn)-1] + "0") }}, arn, pub)
	wantRefusal(t, err, "signing-key", CodeAccount)

	k, err := OpenSigningKey(t.Context(), oneAnswer{SigningAPI: api, sign: func([]byte) []byte { return []byte("no signature") }}, arn, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	digest := sha512.Sum384([]byte("a file"))
	sig, err := k.Sign(nil, digest[:], crypto.SHA384)
	if sig != nil {
		t.Error("there is a signature")
	}
	wantRefusal(t, err, "signing-key", CodeSignature)
}

func TestASigningKeySignsNothingButADigest(t *testing.T) {
	w, api, arn, pub := signingWorld(nil)
	k, err := OpenSigningKey(t.Context(), api, arn, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	for _, c := range []struct {
		digest []byte
		opts   crypto.SignerOpts
	}{{[]byte("the file itself"), crypto.SHA384}, {make([]byte, 48), crypto.SHA256}, {make([]byte, 48), nil}, {nil, crypto.SHA384}} {
		if sig, err := k.Sign(nil, c.digest, c.opts); sig != nil || !errors.Is(err, ErrNotADigest) {
			t.Errorf("%d bytes with %v give %v", len(c.digest), c.opts, err)
		}
	}
	if w.Count("Sign") != 0 {
		t.Error("it reached the service")
	}
}

// The driver of atom gets a client that can make three calls about one key. Every other call, and each of the three
// about another key or with other content, ends here and never reaches the service. The list of the methods is the
// driver's own, so a method that it gains is tested too.
func TestTheClientOfASigningKeyMakesThreeCallsAndNoOther(t *testing.T) {
	w, api, arn, _ := signingWorld(nil)
	narrow := &signingCalls{api: api, arn: arn}
	digest := bytes.Repeat([]byte{7}, 48)
	right := &kms.SignInput{KeyId: &arn, Message: digest, MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384}
	if _, err := narrow.Sign(t.Context(), right); err != nil {
		t.Fatalf("the control is refused: %v", err)
	}
	before := len(w.Calls())
	other := testKeyARN(testRegion)
	bad := func(change func(*kms.SignInput)) *kms.SignInput {
		in := *right
		change(&in)
		return &in
	}
	for i, in := range []*kms.SignInput{
		bad(func(in *kms.SignInput) { in.KeyId = &other }),
		bad(func(in *kms.SignInput) { in.MessageType = types.MessageTypeRaw }),
		bad(func(in *kms.SignInput) { in.SigningAlgorithm = types.SigningAlgorithmSpecEcdsaSha256 }),
		bad(func(in *kms.SignInput) { in.Message = []byte("the file") }),
		bad(func(in *kms.SignInput) { in.GrantTokens = []string{"x"} }),
	} {
		if _, err := narrow.Sign(t.Context(), in); !errors.Is(err, errNoSuchCall) {
			t.Errorf("signature %d gives %v", i, err)
		}
	}
	if _, err := narrow.DescribeKey(t.Context(), &kms.DescribeKeyInput{KeyId: &other}); !errors.Is(err, errNoSuchCall) {
		t.Errorf("DescribeKey of another key gives %v", err)
	}
	if _, err := narrow.GetPublicKey(t.Context(), &kms.GetPublicKeyInput{KeyId: &other}); !errors.Is(err, errNoSuchCall) {
		t.Errorf("GetPublicKey of another key gives %v", err)
	}

	v := reflect.ValueOf(narrow)
	refused := 0
	for i := range v.NumMethod() {
		name := v.Type().Method(i).Name
		if slices.Contains([]string{"DescribeKey", "GetPublicKey", "Sign"}, name) {
			continue
		}
		m := v.Method(i)
		out := m.Call([]reflect.Value{reflect.ValueOf(t.Context()), reflect.New(m.Type().In(1).Elem())})
		if err, _ := out[1].Interface().(error); !errors.Is(err, errNoSuchCall) {
			t.Errorf("%s gives %v", name, err)
		}
		refused++
	}
	if refused < 8 {
		t.Errorf("%d other methods were tried, want at least 8", refused)
	}
	if got := len(w.Calls()); got != before {
		t.Errorf("%d calls reached the service", got-before)
	}
	// The interface itself has the three calls and no more, so the caller cannot hand over a client that can do more.
	if n := reflect.TypeFor[SigningAPI]().NumMethod(); n != 3 {
		t.Errorf("SigningAPI has %d calls, want 3", n)
	}
}
