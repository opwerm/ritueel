package kmstest

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// list is a string or a list of strings.
type list []string

// UnmarshalJSON reads both spellings.
func (l *list) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*l = list{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

// who is a Principal: "*", or lists by kind.
type who struct {
	everyone bool
	by       map[string]list
}

// UnmarshalJSON reads both spellings.
func (w *who) UnmarshalJSON(data []byte) error {
	var star string
	if json.Unmarshal(data, &star) == nil {
		if star != "*" {
			return errors.New("a Principal that is a string other than *")
		}
		w.everyone = true
		return nil
	}
	if err := json.Unmarshal(data, &w.by); err != nil {
		return err
	}
	w.everyone = slices.Contains(w.by["AWS"], "*")
	return nil
}

type statement struct {
	Effect                  string
	Principal, NotPrincipal *who
	Action, NotAction       list
	Resource                list
	Condition               map[string]map[string]list
}

type statements []statement

// UnmarshalJSON reads one statement or a list of them.
func (s *statements) UnmarshalJSON(data []byte) error {
	var one statement
	if json.Unmarshal(data, &one) == nil {
		*s = statements{one}
		return nil
	}
	var many []statement
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type policy struct {
	Version   string
	Statement statements
}

// parse reads a policy. It keeps the last few, because a test asks the same policy about many requests.
func (w *World) parse(text string) (*policy, error) {
	if p, ok := w.parsed[text]; ok {
		return p, nil
	}
	p := &policy{}
	if err := json.Unmarshal([]byte(text), p); err != nil {
		return nil, err
	}
	if len(w.parsed) > 8 {
		clear(w.parsed)
	}
	w.parsed[text] = p
	return p, nil
}

// request is one call as IAM looks at it.
type request struct {
	role    string // the ARN of the role or the user: aws:PrincipalArn
	account string
	action  string
	key     string // the ARN of the key
	context map[string]string
}

// session is the ARN that a policy may also use for the caller, and that GetCallerIdentity gives.
func session(role string) string {
	parts := strings.Split(role, ":")
	name, isRole := strings.CutPrefix(parts[5], "role/")
	if !isRole {
		return role
	}
	return "arn:" + parts[1] + ":sts::" + parts[4] + ":assumed-role/" + name[strings.LastIndexByte(name, '/')+1:] + "/test-session"
}

func accountOf(arn string) string { return strings.Split(arn, ":")[4] }

func rootOf(account string) []string { return []string{account, "arn:aws:iam::" + account + ":root"} }

// answer is what one policy says about a request.
type answer struct {
	deny bool
	// allow is true when a statement allows the request to the caller by name, or to everyone.
	allow bool
	// delegated is true when a statement allows it to the caller's account, which leaves the decision to the identity
	// policies of that account.
	delegated bool
}

// ask applies the statements of a key policy to a request (IAM user guide, "Policy evaluation logic").
func (p *policy) ask(r request) answer {
	var a answer
	for _, st := range p.Statement {
		// A statement with no Action or no Resource has no effect (PutKeyPolicy).
		if len(st.Action)+len(st.NotAction) == 0 || (!slices.Contains(st.Resource, "*") && !slices.Contains(st.Resource, r.key)) {
			continue
		}
		about := func(patterns list) bool {
			return slices.ContainsFunc(patterns, func(pattern string) bool { return like(strings.ToLower(pattern), strings.ToLower(r.action)) })
		}
		if len(st.Action) > 0 && !about(st.Action) || len(st.NotAction) > 0 && about(st.NotAction) {
			continue
		}
		if !holds(st.Condition, r.context) {
			continue
		}
		direct, viaAccount := false, false
		switch {
		case st.NotPrincipal != nil:
			// A role session is left out only when the policy names the role, the session and the account
			// ("Specify all principals except", IAM user guide).
			names := st.NotPrincipal.by["AWS"]
			spared := slices.Contains(names, r.role) && slices.Contains(names, session(r.role)) &&
				slices.ContainsFunc(rootOf(r.account), func(s string) bool { return slices.Contains(names, s) })
			direct = !spared
		case st.Principal != nil:
			names := st.Principal.by["AWS"]
			direct = st.Principal.everyone || slices.Contains(names, r.role) || slices.Contains(names, session(r.role))
			viaAccount = slices.ContainsFunc(rootOf(r.account), func(s string) bool { return slices.Contains(names, s) })
		}
		switch {
		case !direct && !viaAccount:
		case st.Effect == "Deny":
			a.deny = true
		case direct:
			a.allow = true
		default:
			a.delegated = true
		}
	}
	return a
}

// holds reports whether every condition holds: the operators and the keys are joined by AND, the values by OR, and
// the values of a negated operator by NOR.
func holds(conditions map[string]map[string]list, context map[string]string) bool {
	for op, keys := range conditions {
		for key, values := range keys {
			if !holdsOne(op, key, values, context) {
				return false
			}
		}
	}
	return true
}

func holdsOne(op, key string, values list, context map[string]string) bool {
	have, there := "", false
	for name, v := range context { // the names of condition keys are compared without regard to case
		if strings.EqualFold(name, key) {
			have, there = v, true
		}
	}
	if op == "Null" {
		return slices.Contains(values, "true") != there
	}
	if base, all := strings.CutPrefix(op, "ForAllValues:"); all {
		if !there {
			return true
		}
		op = base
	}
	if base, one := strings.CutPrefix(op, "ForAnyValue:"); one {
		if !there {
			return false
		}
		op = base
	}
	if base, optional := strings.CutSuffix(op, "IfExists"); optional {
		if !there {
			return true
		}
		op = base
	}
	var match func(value string) bool
	negated := false
	switch op {
	case "StringNotEquals":
		negated = true
		fallthrough
	case "StringEquals", "Bool":
		match = func(v string) bool { return v == have }
	case "StringEqualsIgnoreCase":
		match = func(v string) bool { return strings.EqualFold(v, have) }
	case "StringNotLike", "ArnNotEquals", "ArnNotLike":
		negated = true
		fallthrough
	case "StringLike", "ArnEquals", "ArnLike":
		match = func(v string) bool { return like(v, have) }
	default:
		panic("kmstest: the made-up service does not know the condition operator " + op)
	}
	if !there {
		return negated // a key that is missing never matches, and a negated operator then holds
	}
	return slices.ContainsFunc(values, match) != negated
}

// like matches with "*" for any run of characters and "?" for one.
func like(pattern, s string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == s
	}
	expr := strings.NewReplacer(`\*`, "(?s:.*)", `\?`, "(?s:.)").Replace(regexp.QuoteMeta(pattern))
	return regexp.MustCompile("^" + expr + "$").MatchString(s)
}

// wellFormed says whether the service takes the policy: its shape, its characters and its length, and that every
// principal exists. A name with a wildcard in a part of it is refused, as IAM does.
func (w *World) wellFormed(text string) bool {
	if len(text) == 0 || strings.ContainsFunc(text, func(c rune) bool { return c != '\t' && c != '\n' && c != '\r' && (c < 0x20 || c > 0xff) }) {
		return false
	}
	p, err := w.parse(text)
	if err != nil || (p.Version != "2012-10-17" && p.Version != "2008-10-17") || len(p.Statement) == 0 {
		return false
	}
	for _, st := range p.Statement {
		if (st.Effect != "Allow" && st.Effect != "Deny") || (st.Principal == nil) == (st.NotPrincipal == nil) {
			return false
		}
		for _, named := range []*who{st.Principal, st.NotPrincipal} {
			if named == nil {
				continue
			}
			for _, s := range named.by["AWS"] {
				if s != "*" && !w.exists(s) {
					return false
				}
			}
		}
	}
	return true
}

func (w *World) exists(principal string) bool {
	for role := range w.identity {
		if principal == role || principal == session(role) || slices.Contains(rootOf(accountOf(role)), principal) {
			return true
		}
	}
	return false
}
