package files_test

import (
	"bytes"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// signingKeyARN is the name of a single key in one Region, whose id has another form than that of a multi-Region key.
func signingKeyARN(account string) string {
	return "arn:aws:kms:eu-central-1:" + account + ":key/" + strings.Join([]string{"0a1b2c3d", "0a1b", "0a1b", "0a1b", "0a1b2c" + "3d4e5f"}, "-")
}

func cloudSigningPlan() map[string]any {
	m := planDoc()
	m["version"], m["bindings"] = 2, map[string]any{"label": "A"}
	m["applies"] = []any{map[string]any{"change": "bind-subkey", "object": "delegations/release"}}
	m["cloud_signing_key"] = map[string]any{
		"account": cloudAccount, "region": "eu-central-1", "admin_role": cloudRole("path/admin"), "signing_role": cloudRole("signing"),
		"deletion_role": cloudRole("deletion"), "policy_sha256": dg('8'),
	}
	return m
}

func TestThePlanOfASigningKeyInTheCloud(t *testing.T) {
	bound := setIn("cloud_signing_key", "key_arn", signingKeyARN(cloudAccount))
	for name, edit := range map[string]func(map[string]any){"a key that is made": nil, "a key that stands": bound} {
		data := canonicalDoc(t, cloudSigningPlan(), edit)
		p, err := files.ReadPlan(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if again, err := p.Canonical(); err != nil || !bytes.Equal(again, data) || p.LowestVersion() != 2 {
			t.Errorf("%s: written back as %s, %v", name, again, err)
		}
		if got := p.CloudSigningKey.KeyPlace(); got != "account "+cloudAccount+", Region eu-central-1" {
			t.Errorf("%s: the place of a key without a name is %q", name, got)
		}
	}
	in := func(member string, v any) func(map[string]any) { return setIn("cloud_signing_key", member, v) }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"version 1":                 {set("version", 1), "version"},
		"an account":                {in("account", "1"), "cloud_signing_key.account"},
		"a Region":                  {in("region", "x"), "cloud_signing_key.region"},
		"a role that is none":       {in("admin_role", "me"), "cloud_signing_key.admin_role"},
		"a role of another account": {in("signing_role", strings.Replace(cloudRole("signing"), cloudAccount, strings.Repeat("9", 12), 1)), "cloud_signing_key.signing_role"},
		"one role twice":            {in("deletion_role", cloudRole("signing")), "cloud_signing_key.deletion_role"},
		"no digest of the policy":   {in("policy_sha256", ""), "cloud_signing_key.policy_sha256"},
		"a multi-Region key":        {in("key_arn", cloudKey("eu-central-1")), "cloud_signing_key.key_arn"},
		"a key of another account":  {in("key_arn", signingKeyARN(strings.Repeat("9", 12))), "cloud_signing_key.key_arn"},
		"a key of another Region":   {in("key_arn", strings.Replace(signingKeyARN(cloudAccount), "eu-central-1", "eu-west-1", 1)), "cloud_signing_key.key_arn"},
		"an empty name of a key":    {in("key_arn", ""), "file"},
		"no bindings":               {without("bindings"), "cloud_signing_key"},
		"another kind beside":       {set("adoption", map[string]any{}), "bindings"},
	} {
		_, err := files.ReadPlan(canonicalDoc(t, cloudSigningPlan(), c.edit))
		wantWords(t, name, err, c.says)
	}
}

func cloudSigningRecord() map[string]any {
	m := applyDoc()
	m["version"], m["confirmation"] = 2, map[string]any{"by": "typed", "at": "2026-11-14T10:00:00Z"}
	m["applied"] = []any{map[string]any{"change": "bind-subkey", "object": "delegations/release"}}
	arn := signingKeyARN(cloudAccount)
	r := requestDoc("release")
	r["store"], r["evidence"] = "aws-kms", map[string]any{"key_arn": arn, "policy_sha256": dg('8')}
	r["policy"].(map[string]any)["delegation"] = map[string]any{"type": "openpgp-subkey", "root": "release", "capability": "sign"}
	m["requests"] = []any{r}
	m["cloud_signing_key"] = map[string]any{"role_session": cloudSession(), "key_arn": arn, "policy_sha256": dg('8')}
	return m
}

func TestTheRecordOfASigningKeyInTheCloud(t *testing.T) {
	data := canonicalDoc(t, cloudSigningRecord(), nil)
	r, err := files.ReadRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := r.Canonical(); err != nil || !bytes.Equal(again, data) || r.LowestVersion() != 2 {
		t.Errorf("written back as %s, %v", again, err)
	}
	in := func(member string, v any) func(map[string]any) { return setIn("cloud_signing_key", member, v) }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		says string
	}{
		"version 1":                  {set("version", 1), "version"},
		"no session":                 {in("role_session", cloudRole("admin")), "cloud_signing_key.role_session"},
		"a multi-Region key":         {in("key_arn", cloudKey("eu-central-1")), "cloud_signing_key.key_arn"},
		"no digest of the policy":    {in("policy_sha256", "8"), "cloud_signing_key.policy_sha256"},
		"another digest":             {in("policy_sha256", dg('9')), "cloud_signing_key.policy_sha256"},
		"another key":                {in("key_arn", signingKeyARN(strings.Repeat("9", 12))), "cloud_signing_key.key_arn"},
		"no member":                  {func(m map[string]any) { delete(m, "cloud_signing_key"); m["version"] = 1 }, "cloud_signing_key: is required"},
		"no request of a cloud key":  {func(m map[string]any) { m["requests"] = []any{requestDoc("release")} }, "cloud_signing_key"},
		"a request beside it":        {func(m map[string]any) { m["requests"] = append(m["requests"].([]any), requestDoc("daily")) }, "cloud_signing_key"},
		"another change":             {set("applied", []any{map[string]any{"change": "adopt", "object": "A"}}), "cloud_signing_key"},
		"the record of a cloud root": {func(m map[string]any) { m["cloud_root"] = cloudRecordDoc()["cloud_root"] }, "cloud_root"},
	} {
		_, err := files.ReadRecord(canonicalDoc(t, cloudSigningRecord(), c.edit))
		wantWords(t, name, err, c.says)
	}
}

// The journal of births names a signing key by its own form of ARN, and only a signing key: a root key is a multi-Region key, and a signing key is none.
// A signing key has no replica.
func TestTheLinesOfASigningKeyInTheCloud(t *testing.T) {
	read := func(purpose, step, place string) error {
		m := map[string]any{"at": "2026-12-30T10:00:00Z", "label": "A", "purpose": purpose, "store": "aws-kms", "place": place}
		if step == "" {
			m["public_key_sha256"] = dg('1')
		} else {
			m["step"] = step
		}
		b, err := canonjson.Canonicalize(encode(t, m, nil))
		if err != nil {
			t.Fatal(err)
		}
		_, err = files.ReadBirthLine(b)
		return err
	}
	arn := signingKeyARN(cloudAccount)
	for step, place := range map[string]string{"asked": "account " + cloudAccount + ", Region eu-central-1", "made": arn, "": arn} {
		if err := read(files.PurposeCloudSigning, step, place); err != nil {
			t.Errorf("the step %q: %v", step, err)
		}
	}
	wantWords(t, "a replica", read(files.PurposeCloudSigning, "replicated", arn), "step")
	wantWords(t, "a multi-Region signing key", read(files.PurposeCloudSigning, "made", cloudKey("eu-central-1")), "place")
	wantWords(t, "a single root key", read("x509-root", "made", arn), "place")
	for step, before := range map[string]string{files.StepAsked: "", files.StepMade: "asked", "": "made"} {
		if got := files.CloudStepBefore(files.PurposeCloudSigning, step); got != before {
			t.Errorf("before %q comes %q, want %q", step, got, before)
		}
	}
}

// The key of a closed ceremony is known by its entry, the time of its subkey, its ARN and its public key, and by nothing less.
func TestTheOriginOfASigningKey(t *testing.T) {
	const at = "2026-11-14T10:00:00Z"
	arn, place := signingKeyARN(cloudAccount), "account "+cloudAccount+", Region eu-central-1"
	plan := func(created string, edits ...func(map[string]any)) *files.Plan {
		m := cloudSigningPlan()
		m["ceremony_time"] = at
		m["bindings"] = map[string]any{"label": "A", "subkeys": []any{map[string]any{"request": "release", "created": created}}}
		for _, edit := range edits {
			edit(m)
		}
		p, err := files.ReadPlan(canonicalDoc(t, m, nil))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	line := func(step, place string) []byte {
		m := map[string]any{"at": at, "label": "A", "purpose": files.PurposeCloudSigning, "store": "aws-kms", "place": place}
		if step == "" {
			m["public_key_sha256"] = dg('1')
		} else {
			m["step"] = step
		}
		b, err := canonjson.Canonicalize(encode(t, m, nil))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	whole := [][]byte{line("asked", place), line("made", arn), line("", arn)}
	o, ok := files.CloudSigningOriginOf(plan(at), whole)
	if !ok || !o.Made("release", at, arn, dg('1')) {
		t.Fatalf("the key that it made: %v, %+v", ok, o)
	}
	for name, made := range map[string]bool{
		"another entry":      o.Made("nightly", at, arn, dg('1')),
		"another time":       o.Made("release", "2026-11-14T10:00:01Z", arn, dg('1')),
		"another key":        o.Made("release", at, signingKeyARN(strings.Repeat("9", 12)), dg('1')),
		"another public key": o.Made("release", at, arn, dg('2')),
	} {
		if made {
			t.Errorf("%s: it is the key", name)
		}
	}
	if what, _ := o.Differs(plan(at).CloudSigningKey); what != "" {
		t.Errorf("the same plan differs in its %s", what)
	}
	for member, want := range map[string]string{"admin_role": "admin role", "signing_role": "signing role", "deletion_role": "deletion role"} {
		if what, was := o.Differs(plan(at, setIn("cloud_signing_key", member, cloudRole("other"))).CloudSigningKey); what != want || was == "" {
			t.Errorf("another %s: %q, it was %q", member, what, was)
		}
	}
	for name, c := range map[string]struct {
		plan  *files.Plan
		lines [][]byte
	}{
		"a birth that stopped":      {plan(at), whole[:2]},
		"no journal":                {plan(at), nil},
		"a subkey of another time":  {plan("2026-11-14T09:00:00Z"), whole},
		"a plan that made no key":   {plan(at, setIn("cloud_signing_key", "key_arn", arn)), whole},
		"a plan with no subkey":     {plan(at, set("bindings", map[string]any{"label": "A"})), whole},
		"a plan of something other": {&files.Plan{CeremonyTime: at}, whole},
	} {
		if _, ok := files.CloudSigningOriginOf(c.plan, c.lines); ok {
			t.Errorf("%s: it made a key", name)
		}
	}
}

// The three lines of a finished birth are held to the plan: the main key, the place and one key.
func TestTheJournalOfASigningKeyIsHeldToItsPlan(t *testing.T) {
	arn, place := signingKeyARN(cloudAccount), "account "+cloudAccount+", Region eu-central-1"
	line := func(label, step, place string) []byte {
		m := map[string]any{"at": "2026-12-30T10:00:00Z", "label": label, "purpose": files.PurposeCloudSigning, "store": "aws-kms", "place": place}
		if step == "" {
			m["public_key_sha256"] = dg('1')
		} else {
			m["step"] = step
		}
		b, err := canonjson.Canonicalize(encode(t, m, nil))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	p, err := files.ReadPlan(canonicalDoc(t, cloudSigningPlan(), nil))
	if err != nil {
		t.Fatal(err)
	}
	asked, made, read := line("A", "asked", place), line("A", "made", arn), line("A", "", arn)
	born, err := files.ReadCloudSigningBirth(p.CloudSigningKey, "A", [][]byte{asked, made, read})
	if err != nil || born.KeyARN != arn || born.PublicKeySHA256 != dg('1') {
		t.Errorf("%+v, %v", born, err)
	}
	other := strings.Replace(arn, "0a1b2c3d-", "1a1b2c3d-", 1)
	abroad := strings.Replace(arn, "eu-central-1", "eu-west-1", 1)
	for name, c := range map[string]struct {
		lines [][]byte
		says  string
	}{
		"a line less":        {[][]byte{asked, made}, "holds 2 lines"},
		"no line":            {nil, "holds 0 lines"},
		"another order":      {[][]byte{made, asked, read}, "line 1"},
		"another main key":   {[][]byte{line("B", "asked", place), made, read}, "line 1"},
		"another place":      {[][]byte{line("A", "asked", "account "+cloudAccount+", Region eu-west-1"), made, read}, "line 1"},
		"a key elsewhere":    {[][]byte{asked, line("A", "made", abroad), line("A", "", abroad)}, "line 2"},
		"another key at end": {[][]byte{asked, made, line("A", "", other)}, "line 3"},
		"no line at all":     {[][]byte{asked, []byte("{}"), read}, "line 2"},
	} {
		_, err := files.ReadCloudSigningBirth(p.CloudSigningKey, "A", c.lines)
		wantWords(t, name, err, c.says)
	}
}
