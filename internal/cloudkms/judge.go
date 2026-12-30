package cloudkms

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/handoff"
	"ritueel.id/ritueel/internal/handoff/evidence/kms"
	"ritueel.id/ritueel/internal/strictjson"
)

// Code is a reason code of the page's checks.
type Code string

// The codes of docs/reference/kms-root.md, "The checks".
const (
	CodeAccount       Code = "kms-account"
	CodeState         Code = "kms-state"
	CodeKeySpec       Code = "kms-key-spec"
	CodeKeyMismatch   Code = "kms-key-mismatch"
	CodePolicySign    Code = "kms-policy-sign"
	CodeExtraSigner   Code = "extra-sign-principal"
	CodePolicyReplica Code = "kms-policy-replica"
	CodePolicyAdmin   Code = "kms-policy-admin"
	CodeGrants        Code = "kms-grants"
	CodeReplica       Code = "kms-replica"
	CodeTags          Code = "kms-tags"
	CodeSession       Code = "kms-session"
)

// finding is one reason to refuse a key. The words are fixed: they hold no text of the service.
type finding struct {
	Code   Code
	Detail string
}

// judge reads a key policy and applies the checks 3, 3a, 3b and 4 to it. It returns every reason to refuse it,
// in the order of the checks and each once, and nothing for a policy that passes.
//
// It reads the text and does not work out what AWS would answer: a Deny statement never makes a bad Allow
// good, and a Resource or a Condition never does either, except the two conditions that check 3 asks for. So it
// can refuse a policy that is harmless, and a person then writes it plainly.
func judge(s Settings, keyARN, policy string) []finding {
	var out []finding
	refuse := func(c Code, detail string) {
		if f := (finding{c, detail}); !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	// SignPrincipals is the strict reader of the hand-off contract. It bounds the text and refuses every member
	// and shape that it does not know, so what follows only has to look.
	signers, err := kms.SignPrincipals(policy)
	statements, ok := readStatements(policy)
	if err != nil || !ok {
		refuse(CodePolicySign, "the key policy cannot be read")
		return out
	}

	// Check 3: the statement for the ceremony role, and its two conditions.
	signs := false
	for _, st := range statements {
		if !st.allows(actSign) || !st.names(s.CeremonyRole) {
			continue
		}
		signs = signs || st.applies(keyARN)
		if !slices.Equal(st.conditions["StringEquals"][condAlgorithm], []string{signingAlgorithm}) {
			refuse(CodePolicySign, "the ceremony role may sign with another algorithm than ECDSA_SHA_384")
		}
		if !slices.Equal(st.conditions["StringEquals"][condMessage], []string{messageType}) {
			refuse(CodePolicySign, "the ceremony role may sign a message that is not a digest")
		}
	}
	if !signs {
		refuse(CodePolicySign, "no statement allows the ceremony role to sign")
	}

	// Check 3a: nobody else, through no action pattern.
	for _, p := range signers {
		switch {
		case p.Kind == handoff.PrincipalRole && p.ARN == s.CeremonyRole:
		case p.Kind == handoff.PrincipalWildcard:
			refuse(CodeExtraSigner, "a wildcard principal may sign")
		case p.Kind == handoff.PrincipalRoot:
			refuse(CodeExtraSigner, "an account root may sign")
		default:
			refuse(CodeExtraSigner, "a principal other than the ceremony role may sign")
		}
	}

	// Check 3b: replicas and the primary Region.
	for _, action := range []string{actReplicate, actUpdatePrimary} {
		if !slices.ContainsFunc(statements, func(st readStatement) bool { return st.deniesAllBut(s.BreakGlassRole, action, keyARN) }) {
			refuse(CodePolicyReplica, "no statement denies "+action+" to everyone but the break-glass role")
		}
	}
	for _, st := range statements {
		if (st.allows(actReplicate) || st.allows(actUpdatePrimary)) && !slices.Equal(st.principals, []string{s.BreakGlassRole}) {
			refuse(CodePolicyReplica, "a statement allows kms:ReplicateKey or kms:UpdatePrimaryRegion to another principal than the break-glass role")
		}
	}

	// Check 4: the admin and break-glass roles do not sign, and no statement allows anything to an account root or
	// to a wildcard. A Deny statement must name everyone, so it is not meant here.
	for _, st := range statements {
		if st.allows(actSign) && st.names(s.AdminRole) {
			refuse(CodePolicyAdmin, "the admin role may sign")
		}
		if st.allows(actSign) && st.names(s.BreakGlassRole) {
			refuse(CodePolicyAdmin, "the break-glass role may sign")
		}
		if st.effect != "Allow" {
			continue
		}
		if slices.ContainsFunc(st.principals, isWildcard) {
			refuse(CodePolicyAdmin, "a statement allows something to a wildcard principal")
		}
		if slices.ContainsFunc(st.principals, isRoot) {
			refuse(CodePolicyAdmin, "a statement allows something to an account root")
		}
	}
	return out
}

// readStatement is a statement as the judge looks at it.
type readStatement struct {
	effect string
	// principals are the strings of Principal: those of its member AWS as they stand, and those of any other member
	// with its name before them ("Service:NAME"), so that neither reads as the other. A NotPrincipal adds
	// "NotPrincipal:*": it is a wildcard, and it is not everyone.
	principals []string
	actions    []string
	notAction  bool
	resources  []string // none for a NotResource and for a statement that has no Resource
	// conditions are the values by operator and by key, both spelt as they stand.
	conditions map[string]map[string][]string
}

// readStatements reads the statements of a policy that SignPrincipals accepted. It reports false for a shape that
// it does not know.
func readStatements(policy string) ([]readStatement, bool) {
	var doc map[string]any
	if err := strictjson.Unmarshal([]byte(policy), &doc, strictjson.Options{MaxBytes: kms.MaxPolicyBytes}); err != nil {
		return nil, false
	}
	list, isList := doc["Statement"].([]any)
	if !isList {
		list = []any{doc["Statement"]}
	}
	out := make([]readStatement, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, false
		}
		st, ok := readOne(m)
		if !ok {
			return nil, false
		}
		out = append(out, st)
	}
	return out, true
}

func readOne(m map[string]any) (readStatement, bool) {
	st := readStatement{conditions: map[string]map[string][]string{}}
	st.effect, _ = m["Effect"].(string)
	var ok bool
	if v, not := m["NotAction"]; not {
		st.notAction = true
		st.actions, ok = texts(v)
	} else {
		st.actions, ok = texts(m["Action"])
	}
	if !ok {
		return st, false
	}
	if v, there := m["Resource"]; there {
		if st.resources, ok = texts(v); !ok {
			return st, false
		}
	}
	if _, not := m["NotPrincipal"]; not {
		st.principals = append(st.principals, "NotPrincipal:*")
	}
	switch p := m["Principal"].(type) {
	case nil:
	case string:
		st.principals = append(st.principals, p)
	case map[string]any:
		for member, v := range p {
			list, ok := texts(v)
			if !ok {
				return st, false
			}
			for _, s := range list {
				if member != "AWS" {
					s = member + ":" + s
				}
				st.principals = append(st.principals, s)
			}
		}
	default:
		return st, false
	}
	if c, there := m["Condition"]; there {
		ops, ok := c.(map[string]any)
		if !ok {
			return st, false
		}
		for op, v := range ops {
			keys, ok := v.(map[string]any)
			if !ok {
				return st, false
			}
			st.conditions[op] = map[string][]string{}
			for key, v := range keys {
				// A value that is not text (true, 5) is legal in a policy. It is never one of the values that the checks ask
				// for, so it is kept as none.
				st.conditions[op][key], _ = texts(v)
			}
		}
	}
	return st, true
}

// texts reads a string or a list of strings.
func texts(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, true
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// covers reports whether the statement is about the action.
func (st readStatement) covers(action string) bool {
	return slices.ContainsFunc(st.actions, func(p string) bool { return matches(p, action) }) != st.notAction
}

func (st readStatement) allows(action string) bool { return st.effect == "Allow" && st.covers(action) }

func (st readStatement) names(principal string) bool {
	return slices.Contains(st.principals, principal)
}

// applies reports whether the statement has a Resource that names this key. AWS takes a statement with no Resource
// and gives it no effect (PutKeyPolicy).
func (st readStatement) applies(keyARN string) bool {
	return slices.Contains(st.resources, "*") || slices.Contains(st.resources, keyARN)
}

// deniesAllBut reports whether the statement denies the action to every principal but the role: a Deny for "*" whose
// only condition is that aws:PrincipalArn is not the role. Every further condition would narrow the denial. The three
// operators are the ones that AWS documents as one and the same for a value with no wildcard. A request with no such
// key is denied too: a negated operator holds when the key is missing.
func (st readStatement) deniesAllBut(role, action, keyARN string) bool {
	if st.effect != "Deny" || !st.covers(action) || !st.applies(keyARN) || !slices.Equal(st.principals, []string{"*"}) || len(st.conditions) != 1 {
		return false
	}
	for _, op := range []string{"ArnNotEquals", "ArnNotLike", "StringNotEquals"} {
		if keys := st.conditions[op]; len(keys) == 1 && slices.Equal(keys[condPrincipal], []string{role}) {
			return true
		}
	}
	return false
}

func isWildcard(principal string) bool { return strings.ContainsAny(principal, "*?") }

// isRoot reports whether the principal is an account: its twelve digits or the ARN of its root.
func isRoot(principal string) bool {
	return len(principal) == 12 && strings.Trim(principal, "0123456789") == "" ||
		strings.HasPrefix(principal, "arn:") && strings.HasSuffix(principal, ":root")
}

// matches reports whether an action pattern of IAM matches the action: "*" is any run of characters, "?" is one,
// and ASCII letters are compared without regard to case.
func matches(pattern, action string) bool {
	p, t := 0, 0
	star, mark := -1, 0
	for t < len(action) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, t
			p++
		case p < len(pattern) && (pattern[p] == '?' || lower(pattern[p]) == lower(action[t])):
			p++
			t++
		case star >= 0:
			mark++
			p, t = star+1, mark
		default:
			return false
		}
	}
	return strings.Trim(pattern[p:], "*") == ""
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
