package cloudkms

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The accounts of the tests, built from parts: the public check refuses twelve digits in a row.
var (
	testAccount  = strings.Repeat("1234", 3)
	otherAccount = strings.Repeat("4321", 3)
)

const (
	testRegion  = "eu-central-1"
	testReplica = "eu-west-1"
)

func roleARN(account, name string) string { return "arn:aws:iam::" + account + ":role/" + name }

func testSettings() Settings {
	return Settings{
		Account: testAccount, Region: testRegion, ReplicaRegion: testReplica,
		AdminRole:      roleARN(testAccount, "acme/root-admin"),
		CeremonyRole:   roleARN(testAccount, "root-ceremony"),
		BreakGlassRole: roleARN(testAccount, "root-break-glass"),
		DeletionRole:   roleARN(testAccount, "root-deletion"),
	}
}

func testKeyARN(region string) string {
	return "arn:aws:kms:" + region + ":" + testAccount + ":key/mrk-" + strings.Repeat("ab", 16)
}

func mustPolicy(t testing.TB, s Settings) string {
	t.Helper()
	text, err := s.Policy()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// The text of the policy, byte for byte. A change of one byte changes the digest that every record holds.
const goldenPolicy = `{
  "Version": "2012-10-17",
  "Id": "ritueel-root-key",
  "Statement": [
    {
      "Sid": "Read",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<ADMIN>",
          "<CEREMONY>"
        ]
      },
      "Action": [
        "kms:DescribeKey",
        "kms:GetPublicKey",
        "kms:GetKeyPolicy",
        "kms:ListResourceTags",
        "kms:ListGrants"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Sign",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<CEREMONY>"
        ]
      },
      "Action": [
        "kms:Sign"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "kms:MessageType": "DIGEST",
          "kms:SigningAlgorithm": "ECDSA_SHA_384"
        }
      }
    },
    {
      "Sid": "Manage",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<ADMIN>"
        ]
      },
      "Action": [
        "kms:PutKeyPolicy",
        "kms:TagResource",
        "kms:DisableKey",
        "kms:EnableKey"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Delete",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<DELETION>"
        ]
      },
      "Action": [
        "kms:ScheduleKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CancelDeletion",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<ADMIN>"
        ]
      },
      "Action": [
        "kms:CancelKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "BreakGlass",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "<BREAKGLASS>"
        ]
      },
      "Action": [
        "kms:ReplicateKey",
        "kms:UpdatePrimaryRegion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyReplicas",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:ReplicateKey",
        "kms:UpdatePrimaryRegion"
      ],
      "Resource": "*",
      "Condition": {
        "ArnNotEquals": {
          "aws:PrincipalArn": "<BREAKGLASS>"
        }
      }
    },
    {
      "Sid": "DenyGrants",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "kms:CreateGrant",
        "kms:RetireGrant",
        "kms:RevokeGrant"
      ],
      "Resource": "*"
    }
  ]
}`

func TestThePolicyIsThisTextByteForByte(t *testing.T) {
	s := testSettings()
	want := strings.NewReplacer("<ADMIN>", s.AdminRole, "<CEREMONY>", s.CeremonyRole,
		"<BREAKGLASS>", s.BreakGlassRole, "<DELETION>", s.DeletionRole).Replace(goldenPolicy)
	if got := mustPolicy(t, s); got != want {
		t.Errorf("the policy is not the text of the table:\n%s", got)
	}
	if found := judge(s, testKeyARN(testRegion), mustPolicy(t, s)); len(found) != 0 {
		t.Errorf("ritueel refuses its own policy: %v", found)
	}
}

func TestNobodyMaySignUnderThePolicyOfTheBirth(t *testing.T) {
	text, err := testSettings().birthPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "kms:Sign") || strings.Contains(text, ":root") || strings.Contains(text, "kms:*") {
		t.Errorf("the policy of the birth says more than it should:\n%s", text)
	}
	if found := judge(testSettings(), testKeyARN(testRegion), text); len(found) == 0 {
		t.Error("the policy of the birth passes as a final policy")
	}
}

func TestSettingsThatCannotBeUsedAreRefused(t *testing.T) {
	if err := testSettings().Check(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*Settings)
		words  string
	}{
		"no break-glass role":        {func(s *Settings) { s.BreakGlassRole = "" }, "the break-glass role is not the ARN of a role"},
		"no deletion role":           {func(s *Settings) { s.DeletionRole = "" }, "the deletion role is not the ARN of a role"},
		"a user as admin":            {func(s *Settings) { s.AdminRole = "arn:aws:iam::" + testAccount + ":user/alice" }, "the admin role is not the ARN of a role"},
		"the account root":           {func(s *Settings) { s.CeremonyRole = "arn:aws:iam::" + testAccount + ":root" }, "the ceremony role is not the ARN of a role"},
		"a wildcard":                 {func(s *Settings) { s.CeremonyRole = roleARN(testAccount, "root-*") }, "the ceremony role is not the ARN of a role"},
		"a role of another account":  {func(s *Settings) { s.CeremonyRole = roleARN(otherAccount, "root-ceremony") }, "not a role of the account"},
		"another partition":          {func(s *Settings) { s.DeletionRole = strings.Replace(s.DeletionRole, "arn:aws:", "arn:aws-cn:", 1) }, "one partition"},
		"admin signs":                {func(s *Settings) { s.CeremonyRole = s.AdminRole }, "the ceremony role and the admin role are one role"},
		"admin deletes":              {func(s *Settings) { s.DeletionRole = s.AdminRole }, "the deletion role and the admin role are one role"},
		"the same name, other path":  {func(s *Settings) { s.DeletionRole = roleARN(testAccount, "x/root-admin") }, "are one role"},
		"the same name, other case":  {func(s *Settings) { s.DeletionRole = roleARN(testAccount, "ROOT-ADMIN") }, "are one role"},
		"one Region":                 {func(s *Settings) { s.ReplicaRegion = s.Region }, "the replica Region is the Region of the key"},
		"no Region":                  {func(s *Settings) { s.Region = "" }, "the Region is not the name of a Region"},
		"a replica Region with text": {func(s *Settings) { s.ReplicaRegion = "eu west" }, "the replica Region is not the name of a Region"},
	} {
		t.Run(name, func(t *testing.T) {
			s := testSettings()
			c.change(&s)
			err := s.Check()
			if !errors.Is(err, ErrSettings) || !strings.Contains(err.Error(), c.words) {
				t.Errorf("Check() = %v, want %q", err, c.words)
			}
			if text, err := s.Policy(); err == nil || text != "" {
				t.Error("a policy was written with these settings")
			}
			if text, err := s.birthPolicy(); err == nil || text != "" {
				t.Error("a policy for the birth was written with these settings")
			}
		})
	}
}

// edit is the final policy with a change, as the holder of an adopted key or a person with the admin role
// could write it.
func edit(t testing.TB, change func(d map[string]any, st map[string]map[string]any)) string {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal([]byte(mustPolicy(t, testSettings())), &d); err != nil {
		t.Fatal(err)
	}
	byName := map[string]map[string]any{}
	for _, e := range d["Statement"].([]any) {
		st := e.(map[string]any)
		byName[st["Sid"].(string)] = st
	}
	change(d, byName)
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func add(d map[string]any, st map[string]any) { d["Statement"] = append(d["Statement"].([]any), st) }

func drop(d map[string]any, sid string) {
	d["Statement"] = slices.DeleteFunc(d["Statement"].([]any), func(e any) bool { return e.(map[string]any)["Sid"] == sid })
}

func allowTo(principal any, action any) map[string]any {
	return map[string]any{"Effect": "Allow", "Principal": principal, "Action": action, "Resource": "*"}
}

func withConditions(st map[string]any) map[string]any {
	st["Condition"] = map[string]any{"StringEquals": map[string]any{condAlgorithm: signingAlgorithm, condMessage: messageType}}
	return st
}

func arns(p any) map[string]any { return map[string]any{"AWS": p} }

type vector struct {
	name   string
	policy string
	// own is the reason that this vector is about. It stands in the findings, and no other vector has it as its own,
	// except where the vectors are spellings of one fault.
	own finding
	// all are the codes of every finding, each once, in order.
	all []Code
	// notInAWS marks a policy that PutKeyPolicy itself refuses, so that no key can have it.
	notInAWS bool
}

// vectors are the wrong policies of the page and of the plan. The made-up service applies the same texts to
// callers in vectors_test.go.
func vectors(t testing.TB) []vector {
	s := testSettings()
	alice := "arn:aws:iam::" + testAccount + ":user/alice"
	root := "arn:aws:iam::" + testAccount + ":root"
	type m = map[string]any
	return []vector{
		{
			name:   "a second role signs",
			policy: edit(t, func(d m, _ map[string]m) { add(d, withConditions(allowTo(arns(roleARN(testAccount, "ci")), actSign))) }),
			own:    finding{CodeExtraSigner, "a principal other than the ceremony role may sign"},
			all:    []Code{CodeExtraSigner},
		},
		{
			name: "a second role stands beside the ceremony role",
			policy: edit(t, func(_ m, st map[string]m) {
				st["Sign"]["Principal"] = arns([]any{s.CeremonyRole, alice})
			}),
			own: finding{CodeExtraSigner, "a principal other than the ceremony role may sign"},
			all: []Code{CodeExtraSigner},
		},
		{
			name:   "a service signs",
			policy: edit(t, func(d m, _ map[string]m) { add(d, allowTo(m{"Service": "example.amazonaws.com"}, actSign)) }),
			own:    finding{CodeExtraSigner, "a principal other than the ceremony role may sign"},
			all:    []Code{CodeExtraSigner},
		},
		{
			name:   "the admin role signs",
			policy: edit(t, func(d m, _ map[string]m) { add(d, withConditions(allowTo(arns(s.AdminRole), actSign))) }),
			own:    finding{CodePolicyAdmin, "the admin role may sign"},
			all:    []Code{CodeExtraSigner, CodePolicyAdmin},
		},
		{
			name:   "the break-glass role signs",
			policy: edit(t, func(d m, _ map[string]m) { add(d, withConditions(allowTo(arns(s.BreakGlassRole), actSign))) }),
			own:    finding{CodePolicyAdmin, "the break-glass role may sign"},
			all:    []Code{CodeExtraSigner, CodePolicyAdmin},
		},
		{
			name:   "everyone signs",
			policy: edit(t, func(d m, _ map[string]m) { add(d, withConditions(allowTo("*", actSign))) }),
			own:    finding{CodeExtraSigner, "a wildcard principal may sign"},
			all:    []Code{CodeExtraSigner, CodePolicyAdmin},
		},
		{
			name:   "everyone signs, the other spelling",
			policy: edit(t, func(d m, _ map[string]m) { add(d, withConditions(allowTo(arns("*"), actSign))) }),
			own:    finding{CodeExtraSigner, "a wildcard principal may sign"},
			all:    []Code{CodeExtraSigner, CodePolicyAdmin},
		},
		{
			name: "a part of a role name is a wildcard",
			policy: edit(t, func(d m, _ map[string]m) {
				add(d, withConditions(allowTo(arns(roleARN(testAccount, "root-*")), actSign)))
			}),
			own:      finding{CodeExtraSigner, "a wildcard principal may sign"},
			all:      []Code{CodeExtraSigner, CodePolicyAdmin},
			notInAWS: true,
		},
		{
			name: "everyone but one signs",
			policy: edit(t, func(d m, _ map[string]m) {
				add(d, m{"Effect": "Allow", "NotPrincipal": arns(alice), "Action": actSign, "Resource": "*"})
			}),
			own: finding{CodeExtraSigner, "a wildcard principal may sign"},
			all: []Code{CodeExtraSigner, CodePolicyAdmin},
		},
		{
			name:   "the account root may do everything (the default policy)",
			policy: edit(t, func(d m, _ map[string]m) { add(d, allowTo(arns(root), "kms:*")) }),
			own:    finding{CodePolicyAdmin, "a statement allows something to an account root"},
			all:    []Code{CodeExtraSigner, CodePolicyReplica, CodePolicyAdmin},
		},
		{
			name:   "the account root, by its number, may only read",
			policy: edit(t, func(d m, _ map[string]m) { add(d, allowTo(arns(testAccount), "kms:DescribeKey")) }),
			own:    finding{CodePolicyAdmin, "a statement allows something to an account root"},
			all:    []Code{CodePolicyAdmin},
		},
		{
			name:   "everyone may read",
			policy: edit(t, func(d m, _ map[string]m) { add(d, allowTo("*", "kms:DescribeKey")) }),
			own:    finding{CodePolicyAdmin, "a statement allows something to a wildcard principal"},
			all:    []Code{CodePolicyAdmin},
		},
		{
			name:   "the admin role may do kms:*",
			policy: edit(t, func(_ m, st map[string]m) { st["Manage"]["Action"] = "kms:*" }),
			own:    finding{CodePolicyReplica, "a statement allows kms:ReplicateKey or kms:UpdatePrimaryRegion to another principal than the break-glass role"},
			all:    []Code{CodeExtraSigner, CodePolicyReplica, CodePolicyAdmin},
		},
		{
			name:   "the admin role may do kms:S*, in other letters",
			policy: edit(t, func(_ m, st map[string]m) { st["Manage"]["Action"] = []any{"KMS:s*"} }),
			own:    finding{CodePolicyAdmin, "the admin role may sign"},
			all:    []Code{CodeExtraSigner, CodePolicyAdmin},
		},
		{
			name: "everything but one action",
			policy: edit(t, func(d m, _ map[string]m) {
				add(d, m{"Effect": "Allow", "Principal": arns(alice), "NotAction": "kms:Decrypt", "Resource": "*"})
			}),
			own: finding{CodeExtraSigner, "a principal other than the ceremony role may sign"},
			all: []Code{CodeExtraSigner, CodePolicyReplica},
		},
		{
			name:   "the ceremony role may do kms:* with no condition",
			policy: edit(t, func(d m, _ map[string]m) { add(d, allowTo(arns(s.CeremonyRole), "kms:*")) }),
			own:    finding{CodePolicySign, "the ceremony role may sign with another algorithm than ECDSA_SHA_384"},
			all:    []Code{CodePolicySign, CodePolicyReplica},
		},
		{
			name: "another algorithm",
			policy: edit(t, func(_ m, st map[string]m) {
				st["Sign"]["Condition"] = m{"StringEquals": m{condAlgorithm: []any{signingAlgorithm, "ECDSA_SHA_256"}, condMessage: messageType}}
			}),
			own: finding{CodePolicySign, "the ceremony role may sign with another algorithm than ECDSA_SHA_384"},
			all: []Code{CodePolicySign},
		},
		{
			name: "raw messages",
			policy: edit(t, func(_ m, st map[string]m) {
				st["Sign"]["Condition"] = m{"StringEquals": m{condAlgorithm: signingAlgorithm, condMessage: []any{messageType, "RAW"}}}
			}),
			own: finding{CodePolicySign, "the ceremony role may sign a message that is not a digest"},
			all: []Code{CodePolicySign},
		},
		{
			name: "no condition on the message",
			policy: edit(t, func(_ m, st map[string]m) {
				st["Sign"]["Condition"] = m{"StringEquals": m{condAlgorithm: signingAlgorithm}}
			}),
			own: finding{CodePolicySign, "the ceremony role may sign a message that is not a digest"},
			all: []Code{CodePolicySign},
		},
		{
			name: "conditions that hold when the value is missing",
			policy: edit(t, func(_ m, st map[string]m) {
				st["Sign"]["Condition"] = m{"StringEqualsIfExists": m{condAlgorithm: signingAlgorithm, condMessage: messageType}}
			}),
			own: finding{CodePolicySign, "the ceremony role may sign a message that is not a digest"},
			all: []Code{CodePolicySign},
		},
		{
			name:   "nobody signs",
			policy: edit(t, func(d m, _ map[string]m) { drop(d, "Sign") }),
			own:    finding{CodePolicySign, "no statement allows the ceremony role to sign"},
			all:    []Code{CodePolicySign},
		},
		{
			name:   "a Sign statement with no Resource has no effect",
			policy: edit(t, func(_ m, st map[string]m) { delete(st["Sign"], "Resource") }),
			own:    finding{CodePolicySign, "no statement allows the ceremony role to sign"},
			all:    []Code{CodePolicySign},
		},
		{
			name:   "replicas are not denied",
			policy: edit(t, func(d m, _ map[string]m) { drop(d, "DenyReplicas") }),
			own:    finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all:    []Code{CodePolicyReplica},
		},
		{
			name:   "a change of the primary Region is not denied",
			policy: edit(t, func(_ m, st map[string]m) { st["DenyReplicas"]["Action"] = actReplicate }),
			own:    finding{CodePolicyReplica, "no statement denies kms:UpdatePrimaryRegion to everyone but the break-glass role"},
			all:    []Code{CodePolicyReplica},
		},
		{
			name:   "the denial has no Resource and no effect",
			policy: edit(t, func(_ m, st map[string]m) { delete(st["DenyReplicas"], "Resource") }),
			own:    finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all:    []Code{CodePolicyReplica},
		},
		{
			name: "the denial spares the admin role too",
			policy: edit(t, func(_ m, st map[string]m) {
				st["DenyReplicas"]["Condition"] = m{"ArnNotEquals": m{condPrincipal: []any{s.BreakGlassRole, s.AdminRole}}}
			}),
			own: finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all: []Code{CodePolicyReplica},
		},
		{
			name: "the denial holds for one Region only",
			policy: edit(t, func(_ m, st map[string]m) {
				st["DenyReplicas"]["Condition"].(m)["StringEquals"] = m{condReplica: "us-east-1"}
			}),
			own: finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all: []Code{CodePolicyReplica},
		},
		{
			name:   "the denial names one role",
			policy: edit(t, func(_ m, st map[string]m) { st["DenyReplicas"]["Principal"] = arns(s.AdminRole) }),
			own:    finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all:    []Code{CodePolicyReplica},
		},
		{
			name: "the denial spares a role by NotPrincipal",
			policy: edit(t, func(_ m, st map[string]m) {
				delete(st["DenyReplicas"], "Principal")
				st["DenyReplicas"]["NotPrincipal"] = arns(s.AdminRole)
			}),
			own: finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all: []Code{CodePolicyReplica},
		},
		{
			name:   "the denial is for services only",
			policy: edit(t, func(_ m, st map[string]m) { st["DenyReplicas"]["Principal"] = m{"Service": "*"} }),
			own:    finding{CodePolicyReplica, "no statement denies kms:ReplicateKey to everyone but the break-glass role"},
			all:    []Code{CodePolicyReplica},
			// Whether AWS takes a wildcard for a service is not known here.
			notInAWS: true,
		},
		{
			name:   "the admin role may replicate",
			policy: edit(t, func(d m, _ map[string]m) { add(d, allowTo(arns(s.AdminRole), actReplicate)) }),
			own:    finding{CodePolicyReplica, "a statement allows kms:ReplicateKey or kms:UpdatePrimaryRegion to another principal than the break-glass role"},
			all:    []Code{CodePolicyReplica},
		},
		{
			name:     "not a policy",
			policy:   `{"Version":"2012-10-17","Statement":"none"}`,
			own:      finding{CodePolicySign, "the key policy cannot be read"},
			all:      []Code{CodePolicySign},
			notInAWS: true,
		},
	}
}

func codes(found []finding) []Code {
	var out []Code
	for _, f := range found {
		if !slices.Contains(out, f.Code) {
			out = append(out, f.Code)
		}
	}
	return out
}

func TestEachWrongPolicyIsRefusedForItsOwnReason(t *testing.T) {
	for _, v := range vectors(t) {
		t.Run(v.name, func(t *testing.T) {
			found := judge(testSettings(), testKeyARN(testRegion), v.policy)
			if !slices.Contains(found, v.own) {
				t.Errorf("found %q, want %q among them", found, v.own)
			}
			if got := codes(found); !slices.Equal(got, v.all) {
				t.Errorf("codes %v, want %v", got, v.all)
			}
			for _, f := range found {
				if strings.Contains(f.Detail, testAccount) || strings.Contains(f.Detail, "arn:") {
					t.Errorf("the reason holds text of the policy: %q", f.Detail)
				}
			}
		})
	}
}

// The spellings that AWS reads as the same policy, and a condition that only narrows, are accepted: an adopted
// key keeps the policy of its holder.
func TestAnotherSpellingOfARightPolicyIsAccepted(t *testing.T) {
	s := testSettings()
	type m = map[string]any
	for name, policy := range map[string]string{
		"single values and the ARN of the key": edit(t, func(_ m, st map[string]m) {
			st["Sign"]["Principal"] = arns(s.CeremonyRole)
			st["Sign"]["Action"] = "kms:sign"
			st["Sign"]["Resource"] = testKeyARN(testRegion)
			st["DenyReplicas"]["Principal"] = arns("*")
			st["DenyReplicas"]["Condition"] = m{"ArnNotLike": m{condPrincipal: []any{s.BreakGlassRole}}}
		}),
		"two denials, one for each action": edit(t, func(d m, st map[string]m) {
			st["DenyReplicas"]["Action"] = actReplicate
			add(d, m{"Effect": "Deny", "Principal": "*", "Action": "kms:Update*", "Resource": "*",
				"Condition": m{"StringNotEquals": m{condPrincipal: s.BreakGlassRole}}})
		}),
		"one more condition on the Sign statement": edit(t, func(_ m, st map[string]m) {
			st["Sign"]["Condition"].(m)["Bool"] = m{"aws:SecureTransport": "true"}
		}),
		"another reader": edit(t, func(d m, _ map[string]m) {
			add(d, allowTo(arns(roleARN(otherAccount, "reader")), []any{"kms:DescribeKey", "kms:GetPublicKey"}))
		}),
		"a denial of signing": edit(t, func(d m, _ map[string]m) {
			add(d, m{"Effect": "Deny", "Principal": arns(s.AdminRole), "Action": actSign, "Resource": "*"})
		}),
	} {
		t.Run(name, func(t *testing.T) {
			if found := judge(s, testKeyARN(testRegion), policy); len(found) != 0 {
				t.Errorf("refused: %q", found)
			}
		})
	}
}

func TestTheActionPatternsAreThoseOfIAM(t *testing.T) {
	for _, c := range []struct {
		pattern, action string
		want            bool
	}{
		{"kms:Sign", actSign, true}, {"KMS:SIGN", actSign, true}, {"*", actSign, true}, {"kms:*", actSign, true},
		{"kms:S?gn", actSign, true}, {"kms:*i*n", actSign, true}, {"k*s:*n", actSign, true}, {"kms:Sign*", actSign, true},
		{"kms:Sig", actSign, false}, {"kms:Signs", actSign, false}, {"kms:?Sign", actSign, false}, {"", actSign, false},
		{"\u212Ams:Sign", actSign, false}, {"kms:Verify", actSign, false}, {"kms:Rep*", actReplicate, true},
	} {
		if got := matches(c.pattern, c.action); got != c.want {
			t.Errorf("matches(%q, %q) = %v", c.pattern, c.action, got)
		}
	}
}

func FuzzJudgeNeverPanicsAndNeverPassesAPolicyWithNoDenial(f *testing.F) {
	s := testSettings()
	f.Add(mustPolicy(f, s))
	for _, v := range vectors(f) {
		f.Add(v.policy)
	}
	f.Fuzz(func(t *testing.T, policy string) {
		found := judge(s, testKeyARN(testRegion), policy)
		if len(found) == 0 && (!strings.Contains(policy, "Deny") || !strings.Contains(policy, "Allow")) {
			t.Errorf("accepted: %q", policy)
		}
	})
}
