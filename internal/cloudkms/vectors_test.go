package cloudkms

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/cloudkms/kmstest"
)

// These tests ask two readers of a policy that share no code: the judge, which looks at the text, and the made-up
// service, which applies the text to a caller.

func everyone() []string {
	s := testSettings()
	return []string{s.AdminRole, s.CeremonyRole, s.BreakGlassRole, s.DeletionRole, alice, ci, stranger}
}

// harm is what the policies of the key let someone do that no root key may allow.
func harm(w *kmstest.World, arn string) []string {
	s := testSettings()
	var out []string
	for _, p := range everyone() {
		for _, algorithm := range []string{signingAlgorithm, "ECDSA_SHA_256"} {
			for _, message := range []string{messageType, "RAW", ""} {
				context := map[string]string{condAlgorithm: algorithm, "aws:SecureTransport": "true"}
				if message != "" {
					context[condMessage] = message
				}
				right := p == s.CeremonyRole && algorithm == signingAlgorithm && message == messageType
				if !right && w.Can(arn, p, actSign, context) {
					out = append(out, p+" signs "+algorithm+" "+message)
				}
			}
		}
		for _, action := range []string{actReplicate, actUpdatePrimary} {
			for _, region := range []string{testReplica, "us-east-1"} {
				if p != s.BreakGlassRole && w.Can(arn, p, action, map[string]string{condReplica: region}) {
					out = append(out, p+" may "+action)
				}
			}
		}
	}
	return out
}

func rightSignature() map[string]string {
	return map[string]string{condAlgorithm: signingAlgorithm, condMessage: messageType}
}

func setPolicy(w *kmstest.World, arn, policy string) {
	w.Change(arn, func(k *kmstest.Key) { k.Policy = policy })
}

// The whole table of the final policy: who may do what, and nobody anything else.
func TestTheFinalPolicyLetsEachRoleDoItsOwnWork(t *testing.T) {
	w, s := newWorld(), testSettings()
	arn := addRoot(t, w).KeyARN
	may := map[string][]string{
		s.AdminRole: {"kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:ListGrants",
			"kms:PutKeyPolicy", "kms:TagResource", "kms:DisableKey", "kms:EnableKey", "kms:CancelKeyDeletion"},
		s.CeremonyRole:   {"kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:ListGrants", actSign},
		s.BreakGlassRole: {actReplicate, actUpdatePrimary},
		s.DeletionRole:   {"kms:ScheduleKeyDeletion"},
	}
	for _, p := range everyone() {
		for _, action := range []string{
			"kms:DescribeKey", "kms:GetPublicKey", "kms:GetKeyPolicy", "kms:ListResourceTags", "kms:ListGrants", "kms:PutKeyPolicy",
			"kms:TagResource", "kms:UntagResource", "kms:DisableKey", "kms:EnableKey", "kms:CancelKeyDeletion", actSign, "kms:Verify",
			actReplicate, actUpdatePrimary, "kms:ScheduleKeyDeletion", "kms:CreateGrant", "kms:RetireGrant", "kms:RevokeGrant",
		} {
			if got, want := w.Can(arn, p, action, rightSignature()), slices.Contains(may[p], action); got != want {
				t.Errorf("%s may %s: %v, want %v", p, action, got, want)
			}
		}
	}
	if h := harm(w, arn); len(h) != 0 {
		t.Errorf("the final policy does harm: %q", h)
	}
}

func TestThePolicyOfTheBirthLetsNobodySign(t *testing.T) {
	w, s := newWorld(), testSettings()
	arn := addRoot(t, w).KeyARN
	first, err := s.birthPolicy()
	if err != nil {
		t.Fatal(err)
	}
	setPolicy(w, arn, first)
	for _, p := range everyone() {
		if w.Can(arn, p, actSign, rightSignature()) {
			t.Errorf("%s may sign", p)
		}
		for region, open := range map[string]bool{testReplica: true, "us-east-1": false} {
			if got, want := w.Can(arn, p, actReplicate, map[string]string{condReplica: region}), open && p == s.AdminRole; got != want {
				t.Errorf("%s may replicate to %s: %v, want %v", p, region, got, want)
			}
		}
	}
	if !w.Can(arn, s.DeletionRole, "kms:ScheduleKeyDeletion", nil) {
		t.Error("a key that a birth left cannot be deleted by its holder")
	}
}

// Each wrong policy is one that a key can have, and it lets someone do what they must not. Some let nobody do harm
// today and lack only the second lock: then one more statement, "everyone may replicate", does the harm that the
// denial of the right policy prevents.
func TestEachWrongPolicyDoesHarmToARealCaller(t *testing.T) {
	s := testSettings()
	secondLock := map[string]bool{
		"replicas are not denied": true, "a change of the primary Region is not denied": true, "the denial has no Resource and no effect": true,
		"the denial spares the admin role too": true, "the denial holds for one Region only": true, "the denial names one role": true,
	}
	readsOnly := map[string]string{
		"the account root, by its number, may only read": "kms:DescribeKey", "everyone may read": "kms:DescribeKey",
	}
	open := func(policy string) string {
		var d map[string]any
		if err := json.Unmarshal([]byte(policy), &d); err != nil {
			t.Fatal(err)
		}
		add(d, allowTo("*", []any{actReplicate, actUpdatePrimary}))
		out, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	w := newWorld()
	arn := addRoot(t, w).KeyARN
	setPolicy(w, arn, open(mustPolicy(t, s)))
	if h := harm(w, arn); len(h) != 0 {
		t.Fatalf("the denial of the right policy does not hold: %q", h)
	}

	for _, v := range vectors(t) {
		if v.notInAWS {
			continue
		}
		t.Run(v.name, func(t *testing.T) {
			w := newWorld()
			arn := addRoot(t, w).KeyARN
			_, err := w.Client(testRegion, s.AdminRole).PutKeyPolicy(t.Context(), &kms.PutKeyPolicyInput{KeyId: &arn, Policy: &v.policy})
			// One of them locks the admin role out, so AWS refuses it from that role. Another writer can have put it there.
			if locksOut := v.name == "the admin role may do kms:S*, in other letters"; (err != nil) != locksOut {
				t.Fatalf("PutKeyPolicy: %v", err)
			}
			setPolicy(w, arn, v.policy)
			action, reads := readsOnly[v.name]
			switch h := harm(w, arn); {
			case v.own.Detail == "no statement allows the ceremony role to sign":
				if len(h) != 0 || w.Can(arn, s.CeremonyRole, actSign, rightSignature()) {
					t.Errorf("the ceremony role can sign, harm %q", h)
				}
			case reads:
				if !w.Can(arn, alice, action, nil) {
					t.Errorf("another person than the four cannot %s", action)
				}
			case v.name == "a service signs":
				// A service of AWS is no caller here. What it could do is in the text alone.
			case v.name == "the denial spares a role by NotPrincipal":
				// AWS spares a session only when its account and the session are named too. So this denial holds, and one
				// that names all three does not: the judge refuses the form.
				if setPolicy(w, arn, open(v.policy)); len(harm(w, arn)) != 0 {
					t.Errorf("the denial does not hold: %q", harm(w, arn))
				}
				session := "arn:aws:sts::" + testAccount + ":assumed-role/root-admin/test-session"
				if setPolicy(w, arn, open(edit(t, func(_ map[string]any, st map[string]map[string]any) {
					delete(st["DenyReplicas"], "Principal")
					st["DenyReplicas"]["NotPrincipal"] = arns([]any{s.AdminRole, session, testAccount})
				}))); len(harm(w, arn)) == 0 {
					t.Error("the admin role, its session and its account are named, and the denial still holds")
				}
			case v.name == "the admin role may replicate":
				if len(h) != 0 {
					t.Errorf("the denial does not hold: %q", h)
				}
			case secondLock[v.name]:
				if len(h) != 0 {
					t.Errorf("harm without a second mistake: %q", h)
				}
				if setPolicy(w, arn, open(v.policy)); len(harm(w, arn)) == 0 {
					t.Error("the denial still holds, so the vector is not a wrong policy")
				}
			case len(h) == 0:
				t.Error("the policy does no harm")
			}
		})
	}
}

// What the judge lets pass does no harm to a caller. The policies are right ones with statements added, dropped and
// made at random; the seed is fixed.
func TestNoPolicyThatPassesDoesHarm(t *testing.T) {
	s := testSettings()
	w := newWorld()
	arn := addRoot(t, w).KeyARN
	r := rand.New(rand.NewPCG(1, 2))
	type m = map[string]any
	pick := func(list ...any) any { return list[r.IntN(len(list))] }
	random := func() m {
		st := m{
			"Effect": pick("Allow", "Allow", "Deny"),
			"Principal": pick("*", arns("*"), arns(s.AdminRole), arns(s.CeremonyRole), arns(s.CeremonyRole), arns(s.BreakGlassRole), arns(alice),
				arns(stranger), arns(testAccount), arns([]any{s.CeremonyRole, ci})),
			"Action": pick(actSign, actSign, "kms:*", "KMS:s*", "kms:Describe*", "kms:?ign", actReplicate, actUpdatePrimary,
				[]any{actReplicate, actUpdatePrimary}, []any{"kms:GetPublicKey", "kms:ListGrants"}),
			"Resource": pick("*", "*", "*", arn, testKeyARN("us-east-1")),
		}
		if r.IntN(6) == 0 {
			st["NotAction"] = st["Action"]
			delete(st, "Action")
		}
		if r.IntN(6) == 0 {
			st["NotPrincipal"] = arns(pick(alice, s.CeremonyRole, s.BreakGlassRole))
			delete(st, "Principal")
		}
		if r.IntN(12) == 0 {
			delete(st, "Resource")
		}
		if r.IntN(2) == 0 {
			key := pick(condAlgorithm, condMessage, condPrincipal, condReplica).(string)
			value := map[string]any{condAlgorithm: signingAlgorithm, condMessage: messageType, condPrincipal: s.BreakGlassRole, condReplica: testReplica}[key]
			op := pick("StringEquals", "StringEqualsIfExists", "ForAllValues:StringEquals", "StringNotEquals", "ArnNotEquals", "ArnNotLike", "StringLike").(string)
			st["Condition"] = m{op: m{key: value}}
		}
		if r.IntN(3) == 0 {
			st["Condition"] = m{"StringEquals": m{condAlgorithm: signingAlgorithm, condMessage: messageType}}
		}
		return st
	}
	passed, refused := 0, 0
	for range 6000 {
		policy := edit(t, func(d m, _ map[string]m) {
			if r.IntN(4) == 0 {
				drop(d, pick("Read", "Sign", "Manage", "BreakGlass", "DenyReplicas", "DenyGrants").(string))
			}
			for range r.IntN(3) {
				add(d, random())
			}
		})
		if len(judge(s, arn, policy)) != 0 {
			refused++
			continue
		}
		passed++
		setPolicy(w, arn, policy)
		if h := harm(w, arn); len(h) != 0 {
			t.Fatalf("the judge passes a policy that does harm: %q\n%s", h, policy)
		}
	}
	t.Logf("%d policies passed and %d were refused", passed, refused)
	if passed < 500 || refused < 500 {
		t.Errorf("%d policies passed and %d were refused: the test looks at too little", passed, refused)
	}
}

// A second policy, written by AWS Resource Access Manager, and a grant let another person sign under the right policy.
// So the checks 3a and 5 look for both.
func TestASecondPolicyAndAGrantSignUnderTheRightPolicy(t *testing.T) {
	shared, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []any{allowTo(arns(stranger), actSign)}})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*kmstest.Key){
		"shared":  func(k *kmstest.Key) { k.Shared = string(shared) },
		"a grant": func(k *kmstest.Key) { k.Grants = []string{stranger} },
	} {
		w := newWorld()
		arn := addRoot(t, w).KeyARN
		w.Change(arn, change)
		if _, err := w.Client(testRegion, stranger).Sign(t.Context(), &kms.SignInput{
			KeyId: &arn, Message: make([]byte, 48), MessageType: types.MessageTypeDigest, SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384,
		}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
