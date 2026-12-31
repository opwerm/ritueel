package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/keystore/port"
)

// answer is how one run of ritueel ended.
type answer struct {
	code           int
	stdout, stderr string
}

// program runs ritueel with the arguments. A zero time is the program file on the clock of the computer; another time is the
// code of ritueel in this process, with a clock that stands there.
type program func(ctx context.Context, at time.Time, args ...string) (answer, error)

// state is what the run keeps in WORK/state.json, so that a run that stopped goes on and the clean-up finds every key. It
// is written before the next call to the service.
type state struct {
	// Keys are the ARNs of the primary keys and of the single key.
	Keys []string `json:"keys"`
	// Nameless is how many keys this script asked for that may exist and whose name did not come back.
	Nameless int    `json:"nameless,omitempty"`
	Probe    string `json:"probe,omitempty"`
	Signing  string `json:"signing,omitempty"`
	// Bundles are the folders in which ritueel may have made a key: their journals name it.
	Bundles []string `json:"bundles,omitempty"`
	// Good is the bundle after the last ceremony that ended well.
	Good  string   `json:"good,omitempty"`
	Done  []string `json:"done,omitempty"`
	Tries int      `json:"tries"`
	Logs  int      `json:"logs"`
	// Cleaned is true from the start of the clean-up on.
	Cleaned bool `json:"cleaned,omitempty"`
}

type runner struct {
	set     *settings
	out     io.Writer
	connect func(ctx context.Context, s cloudkms.Settings, profile string) (cloudkms.RealRunRole, error)
	ritueel program
	now     func() time.Time
	pause   func(context.Context, time.Duration) error

	state state
	aws   cloudkms.RealRun
	// asked is how many keys the journals of ritueel say were asked for and give no name for.
	asked int
}

// say prints a line without the names of the account, the roles and the profiles.
func (r *runner) say(format string, args ...any) {
	_, _ = fmt.Fprintln(r.out, r.set.mask(fmt.Sprintf(format, args...)))
}

func (r *runner) path(name string) string { return filepath.Join(r.set.work, name) }

func (r *runner) load() error {
	if err := os.MkdirAll(r.set.work, 0o700); err != nil {
		return errors.New("the folder WORK cannot be made")
	}
	data, err := os.ReadFile(r.path("state.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(data, &r.state)
	}
	if err != nil {
		return errors.New("state.json in WORK cannot be read, and it says which keys were made: repair it, do not remove it")
	}
	return nil
}

func (r *runner) save() error {
	data, err := json.MarshalIndent(r.state, "", "  ")
	if err != nil {
		return err
	}
	name := r.path("state.json")
	f, err := os.OpenFile(name+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return errors.New("state.json cannot be written")
	}
	_, err = f.Write(append(data, '\n'))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return errors.New("state.json cannot be written")
	}
	return os.Rename(name+".new", name)
}

// made notes a key at once. A replica has the id of its primary and is not noted.
func (r *runner) made(arn string) error {
	if !strings.Contains(arn, ":kms:"+r.set.cloud.Region+":") || slices.Contains(r.state.Keys, arn) {
		return nil
	}
	r.state.Keys = append(r.state.Keys, arn)
	r.say("  made: %s", arn)
	return r.save()
}

// journals notes the keys that the birth journals of the bundles name, also of a run of ritueel that was killed. A journal
// that says "asked" once more than it says "made" stands for a key whose name did not come back.
func (r *runner) journals() error {
	r.asked = 0
	for _, bundle := range r.state.Bundles {
		found, err := filepath.Glob(filepath.Join(bundle, "history", "*", files.BirthsFile))
		if err != nil {
			return err
		}
		for _, name := range found {
			data, err := os.ReadFile(name)
			if err != nil {
				return errors.New("a birth journal cannot be read, and it says which keys were made")
			}
			for _, line := range bytes.Split(data, []byte("\n")) {
				l, err := files.ReadBirthLine(line)
				if err != nil {
					continue // a line that was cut off comes after a whole one that says "asked"
				}
				switch l.Step {
				case files.StepAsked:
					r.asked++
				case files.StepMade:
					r.asked--
				}
				if strings.HasPrefix(l.Place, "arn:") {
					if err := r.made(l.Place); err != nil {
						return err
					}
				}
			}
		}
	}
	return r.save()
}

// birthStopped notes what a birth that this script asked for itself left.
func (r *runner) birthStopped(err error) error {
	var b *cloudkms.BirthError
	if errors.As(err, &b) && b.Unknown {
		r.state.Nameless++
		return errors.Join(err, r.save())
	}
	return err
}

// take connects the five roles and looks at each session.
func (r *runner) take(ctx context.Context) error {
	r.aws = cloudkms.RealRun{Settings: r.set.cloud, ReaderRole: r.set.readerRole, WaitDays: r.set.waitDays, Pause: r.pause}
	for _, x := range []struct {
		name string
		role *cloudkms.RealRunRole
	}{{"admin", &r.aws.Admin}, {"ceremony", &r.aws.Ceremony}, {"reader", &r.aws.Reader}, {"break-glass", &r.aws.BreakGlass}, {"deletion", &r.aws.Deletion}} {
		role, err := r.connect(ctx, r.set.cloud, r.set.profiles[x.name])
		if err != nil {
			return fmt.Errorf("the %s role: %w", x.name, err)
		}
		*x.role = role
	}
	if err := r.aws.Sessions(ctx); err != nil {
		return err
	}
	r.say("each of the five profiles is a session of its role")
	return nil
}

// count counts the keys of the run: those that the account shows with the tag, those that this run noted, and those whose name
// did not come back. It refuses when more keys would come above the limit.
func (r *runner) count(ctx context.Context, more int) error {
	if err := r.journals(); err != nil {
		return err
	}
	found, unread, err := r.aws.TestKeys(ctx)
	if err != nil {
		return err
	}
	ids := map[string]bool{}
	waiting := 0
	for _, k := range found {
		ids[k.ID] = true
		if k.Waits {
			waiting++
		}
	}
	for _, arn := range r.state.Keys {
		ids[keyID(arn)] = true
	}
	have := len(ids) + r.state.Nameless + r.asked
	r.say("test keys: %d (%d wait for their deletion), %d more to make, the limit is %d; %d other keys in both Regions did not show their tags to the admin role",
		have, waiting, more, maxKeys, unread)
	if have+more > maxKeys {
		return fmt.Errorf("%d test keys and %d more are above the limit of %d, so no key was asked for", have, more, maxKeys)
	}
	return nil
}

func keyID(arn string) string { return arn[strings.LastIndexByte(arn, '/')+1:] }

// run does every step that is not done, and then the clean-up. A step that fails stops it and nothing is cleaned.
func (r *runner) run(ctx context.Context) error {
	if day := r.now(); day.Before(r.set.notBefore) {
		return errors.New("the environment file does not allow a run before " + r.set.notBefore.Format(time.DateOnly))
	}
	if err := r.load(); err != nil {
		return err
	}
	if r.state.Cleaned {
		return errors.New("the clean-up of this run began already: give a new run a new folder WORK, and run clean again to finish this one")
	}
	if err := r.take(ctx); err != nil {
		return err
	}
	for i, s := range steps {
		if slices.Contains(r.state.Done, s.name) {
			r.say("%d. %s: done before", i+1, s.name)
			continue
		}
		r.say("%d. %s", i+1, s.name)
		if s.keys > 0 {
			more, _ := need(r.state.Done)
			if err := r.count(ctx, more); err != nil {
				return err
			}
		}
		r.state.Tries++
		if err := r.save(); err != nil {
			return err
		}
		if err := s.do(r, ctx); err != nil {
			return fmt.Errorf("step %d, %s: %w\nnothing was cleaned. Run again to go on from this step, or run clean to end every key of this run", i+1, s.name, err)
		}
		r.state.Done = append(r.state.Done, s.name)
		if err := r.save(); err != nil {
			return err
		}
	}
	r.say("%d. clean-up", len(steps)+1)
	return r.end(ctx, false)
}

// do runs ritueel, keeps all that it says in a file of WORK, and gives an error when it does not end with exit code 0.
func (r *runner) do(ctx context.Context, at time.Time, args ...string) (answer, error) {
	a, err := r.try(ctx, at, args...)
	if err == nil && a.code != 0 {
		text := strings.TrimSpace(a.stderr)
		if n := len(text); n > 1500 {
			text = "[...] " + text[n-1500:]
		}
		err = fmt.Errorf("ritueel ended with exit code %d: %s", a.code, text)
	}
	return a, err
}

func (r *runner) try(ctx context.Context, at time.Time, args ...string) (answer, error) {
	var shown []string
	for _, a := range args {
		shown = append(shown, strings.ReplaceAll(a, r.set.work, "WORK"))
	}
	r.state.Logs++
	name := fmt.Sprintf("said-%02d.txt", r.state.Logs)
	r.say("  ritueel %s  (%s)", strings.Join(shown, " "), name)
	a, err := r.ritueel(ctx, at, args...)
	if err != nil {
		return a, errors.New("ritueel did not run")
	}
	text := fmt.Sprintf("ritueel %q\nexit code %d\n\nstandard output:\n%s\nstandard error:\n%s", args, a.code, a.stdout, a.stderr)
	if err := os.WriteFile(r.path(name), []byte(text), 0o600); err != nil {
		return a, errors.New("what ritueel said cannot be kept in WORK")
	}
	return a, r.save()
}

// plan makes a plan and gives the command line that applies it.
func (r *runner) plan(ctx context.Context, at time.Time, bundle string, flags ...string) (plan []string, err error) {
	// two ceremonies of one second have one name
	if err := r.pause(ctx, 1100*time.Millisecond); err != nil {
		return nil, err
	}
	a, err := r.do(ctx, at, append([]string{"--dir", bundle, "--output", "json", "apply", "--plan-only"}, flags...)...)
	if err != nil {
		return nil, err
	}
	var got struct {
		Plan struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"plan"`
	}
	if err := json.Unmarshal([]byte(a.stdout), &got); err != nil || got.Plan.Path == "" {
		return nil, errors.New("ritueel gave no plan")
	}
	return []string{"--dir", bundle, "apply", got.Plan.Path, "--confirm", got.Plan.SHA256}, nil
}

func (r *runner) ceremonyFlag() []string {
	return []string{"--ceremony-profile", r.set.profiles["ceremony"]}
}

// history checks the history of a bundle.
func (r *runner) history(ctx context.Context, at time.Time, bundle string) error {
	if !at.IsZero() {
		at = at.Add(time.Second)
	}
	_, err := r.do(ctx, at, "--dir", bundle, "check", "history")
	return err
}

// next copies the last good bundle into a new folder, so that a step that stops spoils nothing and can be done again.
func (r *runner) next(name string) (string, error) {
	to := r.path(fmt.Sprintf("%s-%d", name, r.state.Tries))
	if err := os.CopyFS(to, os.DirFS(r.state.Good)); err != nil {
		return "", errors.New("the bundle cannot be copied")
	}
	return to, nil
}

func probeTags() cloudkms.Tags {
	return cloudkms.Tags{Root: "kmsrun-probe", Purpose: port.PurposeX509Root, Test: true}
}

func (r *runner) probe(ctx context.Context) error {
	if r.state.Probe == "" {
		born, err := r.aws.MakeProbe(ctx, probeTags(), r.made)
		if err != nil {
			return r.birthStopped(err)
		}
		r.state.Probe = born.KeyARN
		if err := r.save(); err != nil {
			return err
		}
		r.say("  the break-glass role made the replica, and both have the final key policy")
		if len(born.NotChecked) > 0 {
			r.say("  the admin role may not read the grants of a key, so it did not run check %s", strings.Join(born.NotChecked, " and "))
		}
	}
	rep, err := r.aws.Check(ctx, r.state.Probe, probeTags())
	if err != nil {
		return err
	}
	denied := false
	for _, x := range rep.Results {
		r.say("  check %-2s %s", x.Check, x.Outcome)
		denied = denied || x.Outcome == cloudkms.Denied
	}
	if err := rep.Err(); err != nil {
		if denied {
			return fmt.Errorf("%w. A ceremony of ritueel runs every check, so it would stop too, after it made its keys: "+
				"the own policy of the ceremony role has to allow kms:ListResourceTags and kms:ListGrants for the test keys", err)
		}
		return err
	}
	all, err := r.aws.Attempts(ctx, r.state.Probe)
	bad := 0
	for _, a := range all {
		r.say("  %s: %s%s", a.What, a.Answer, wrongWords(a))
		if !a.Good() {
			bad++
		}
	}
	if err != nil {
		return err
	}
	if bad > 0 {
		return fmt.Errorf("the service answered %d of %d calls in another way than it has to", bad, len(all))
	}
	return nil
}

func wrongWords(a cloudkms.Attempt) string {
	if a.Good() {
		return ""
	}
	return "  <-- WRONG"
}

func (r *runner) birth(ctx context.Context) error {
	bundle := r.path(fmt.Sprintf("birth-%d", r.state.Tries))
	outside := bundle + "-outside"
	if err := os.Mkdir(outside, 0o700); err != nil {
		return errors.New("the folder for the revocation files cannot be made")
	}
	if _, err := r.do(ctx, time.Time{}, "new", "--test-root", bundle); err != nil {
		return err
	}
	// Without this mark ritueel gives the keys no tag of a test key, and then nothing here could end them.
	for _, name := range []string{"x509.yaml", "openpgp.yaml"} {
		data, err := os.ReadFile(filepath.Join(bundle, "want", "roots", name))
		if err != nil || !strings.Contains(string(data), "\ntest: true") {
			return errors.New("ritueel new made no test root, so no key was asked for")
		}
	}
	c := r.set.cloud
	text := "version: 1\nname: Example\nrelease_address: release@example.org\npolicy:\n  stores: [aws-kms]\n  min_firmware: 5.7.0\n" +
		"  pin_policy: [once, always]\n  require_name_constraints: true\n  validity_months: 13\nroot_keys:\n  - {label: A, store: aws-kms}\n" +
		"aws_kms:\n  account: \"" + c.Account + "\"\n  region: " + c.Region + "\n  replica_region: " + c.ReplicaRegion + "\n  admin_role: " + c.AdminRole +
		"\n  ceremony_role: " + c.CeremonyRole + "\n  break_glass_role: " + c.BreakGlassRole + "\n  deletion_role: " + c.DeletionRole + "\n"
	if err := os.WriteFile(filepath.Join(bundle, "ritueel.yaml"), []byte(text), 0o600); err != nil {
		return err
	}
	plan, err := r.plan(ctx, time.Time{}, bundle)
	if err != nil {
		return err
	}
	r.state.Bundles = append(r.state.Bundles, bundle)
	if err := r.save(); err != nil {
		return err
	}
	_, err = r.do(ctx, time.Time{}, append(append(plan, "--revocation-dir", outside, "--admin-profile", r.set.profiles["admin"]), r.ceremonyFlag()...)...)
	if err := errors.Join(err, r.journals()); err != nil {
		return err
	}
	if err := r.history(ctx, time.Time{}, bundle); err != nil {
		return err
	}
	r.state.Good = bundle
	return nil
}

func (r *runner) signingKey(ctx context.Context) error {
	if r.state.Signing != "" {
		return nil
	}
	arn, _, err := r.aws.MakeSigningKey(ctx, "kmsrun-signing", r.made)
	if err != nil {
		return r.birthStopped(err)
	}
	r.state.Signing = arn
	return nil
}

func (r *runner) proof(ctx context.Context) error {
	bundle, err := r.next("proof")
	if err != nil {
		return err
	}
	key, err := r.aws.OpenSigningKey(ctx, r.state.Signing)
	if err != nil {
		return err
	}
	defer key.Close()
	request, err := proofRequest(key, r.state.Signing)
	if err != nil {
		return err
	}
	if err := put(bundle, request); err != nil {
		return err
	}
	if _, err := r.do(ctx, time.Time{}, "--dir", bundle, "check", "request", proofStem, "--delegation", proofStem); err != nil {
		return err
	}
	return r.intermediate(ctx, bundle, proofStem, 2)
}

// intermediate signs the request and counts the files of the answer.
func (r *runner) intermediate(ctx context.Context, bundle, stem string, want int) error {
	plan, err := r.plan(ctx, time.Time{}, bundle, r.ceremonyFlag()...)
	if err != nil {
		return err
	}
	return r.sign(ctx, bundle, stem, want, plan)
}

func (r *runner) sign(ctx context.Context, bundle, stem string, want int, plan []string) error {
	dir := filepath.Join(bundle, "requests", stem)
	before, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if _, err := r.do(ctx, time.Time{}, append(plan, r.ceremonyFlag()...)...); err != nil {
		return err
	}
	if err := r.history(ctx, time.Time{}, bundle); err != nil {
		return err
	}
	after, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if n := len(after) - len(before); n != want {
		return fmt.Errorf("the answer has %d files, want %d", n, want)
	}
	r.say("  the answer has the right number of files: %d", want)
	r.state.Good = bundle
	return nil
}

func (r *runner) plain(ctx context.Context) error {
	bundle, err := r.next("plain")
	if err != nil {
		return err
	}
	request, err := plainRequest()
	if err != nil {
		return err
	}
	if err := put(bundle, request); err != nil {
		return err
	}
	plan, err := r.plan(ctx, time.Time{}, bundle, r.ceremonyFlag()...)
	if err != nil {
		return err
	}
	if err := r.stops(ctx, bundle, plan); err != nil {
		return err
	}
	return r.sign(ctx, bundle, plainStem, 1, plan)
}

// stops applies the plan while no trust set can be written. ritueel has to see that before the first signature.
func (r *runner) stops(ctx context.Context, bundle string, plan []string) error {
	trust := filepath.Join(bundle, "trust")
	if err := os.Chmod(trust, 0o500); err != nil {
		return err
	}
	a, err := r.try(ctx, time.Time{}, append(slices.Clone(plan), r.ceremonyFlag()...)...)
	if err := errors.Join(err, os.Chmod(trust, 0o700)); err != nil {
		return err
	}
	attempt := filepath.Join(bundle, filepath.Dir(filepath.FromSlash(plan[3])), files.AttemptFile)
	if filepath.IsAbs(plan[3]) {
		attempt = filepath.Join(filepath.Dir(plan[3]), files.AttemptFile)
	}
	if _, err := os.Lstat(attempt); a.code == 0 || !strings.Contains(a.stderr, "nothing was signed") || !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("ritueel did not stop before the first signature while its record could not be written: exit code %d", a.code)
	}
	r.say("  it stopped before its attempt and signed nothing, as it has to")
	return nil
}

func (r *runner) release(ctx context.Context) error {
	dir := r.path(fmt.Sprintf("release-%d", r.state.Tries))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	key, err := r.aws.OpenSigningKey(ctx, r.state.Signing)
	if err != nil {
		return err
	}
	defer key.Close()
	public, fingerprint, err := releaseKeys(key, r.now())
	if err != nil {
		return err
	}
	file, ring := filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "release.asc")
	if err := errors.Join(os.WriteFile(file, []byte("a run with test keys\n"), 0o600), os.WriteFile(ring, public, 0o600)); err != nil {
		return err
	}
	if _, err := r.do(ctx, time.Time{}, "sign", "release", file, "--public", ring, "--signing-key", fingerprint, "--kms-key", r.state.Signing); err != nil {
		return err
	}
	if _, err := os.Stat(file + ".asc"); err != nil {
		return errors.New("there is no signature file")
	}
	return nil
}

// renewalMonths is how far ahead the clock of the renewal stands: a root list lives 13 months, and its renewal is due in the
// last three.
const renewalMonths = 10

func (r *runner) renewal(ctx context.Context) error {
	bundle, err := r.next("renewal")
	if err != nil {
		return err
	}
	at := r.now().UTC().Truncate(time.Second).AddDate(0, renewalMonths, 0)
	// both intermediates of the steps before are due then, and no service brings a new request, so the plan goes on without them
	// (record 0007, rule 19); the saved plan names them, so the run of it takes no flag for them
	plan, err := r.plan(ctx, at, bundle, append(r.ceremonyFlag(), "--allow-missing", proofStem, "--allow-missing", plainStem)...)
	if err != nil {
		return err
	}
	if _, err := r.do(ctx, at, append(plan, r.ceremonyFlag()...)...); err != nil {
		return err
	}
	return r.history(ctx, at, bundle) // it is no good bundle: its last ceremony lies ahead
}

// clean is the clean-up as a command of its own.
func (r *runner) clean(ctx context.Context, every bool) error {
	if err := r.load(); err != nil {
		return err
	}
	if err := r.take(ctx); err != nil {
		return err
	}
	return r.end(ctx, every)
}

// end ends every key of the run, and with every each other key that has the tag of a test key. It can be called again.
func (r *runner) end(ctx context.Context, every bool) error {
	r.state.Cleaned = true
	if err := r.journals(); err != nil {
		return err
	}
	found, _, err := r.aws.TestKeys(ctx)
	if err != nil {
		return err
	}
	keys := slices.Clone(r.state.Keys)
	var others []string
	for _, k := range found {
		if slices.ContainsFunc(keys, func(arn string) bool { return keyID(arn) == k.ID }) {
			continue
		}
		others = append(others, k.ARNs[0])
	}
	if every {
		keys, others = append(keys, others...), nil
	}
	var failed error
	for _, arn := range keys {
		ended, err := r.aws.End(ctx, arn)
		var ce *cloudkms.CallError
		switch {
		case errors.As(err, &ce) && ce.Call == "DescribeKey" && ce.Code == "NotFoundException" && len(ended) == 0:
			r.say("  %s: the service does not know it any more", arn)
		case err != nil:
			r.say("  %s: NOT ENDED", arn)
			failed = errors.Join(failed, err)
		}
	}
	if r.state.Probe != "" && failed == nil {
		a, err := r.aws.SignWaiting(ctx, r.state.Probe)
		if err != nil {
			r.say("  %s: no answer, which shows nothing", a.What)
		} else {
			r.say("  %s: %s%s", a.What, a.Answer, wrongWords(a))
		}
	}
	return errors.Join(failed, r.list(ctx, others))
}

// list prints every test key of the account and its state. It is an error when one does not wait for its deletion.
func (r *runner) list(ctx context.Context, others []string) error {
	found, unread, err := r.aws.TestKeys(ctx)
	if err != nil {
		return err
	}
	r.say("test keys in the account: %d; %d other keys did not show their tags to the admin role", len(found), unread)
	awake := 0
	for _, k := range found {
		word := "waits for its deletion"
		if !k.Waits {
			word = "STANDS"
			awake++
		}
		for _, arn := range k.ARNs {
			r.say("  %s  %s  (%s)", arn, word, k.Root)
		}
	}
	if len(others) > 0 {
		r.say("%d of them are not of this run, so they were left. To end every key with the tag ritueel-test=true: kmsrun -env FILE -yes -every clean", len(others))
	}
	if r.state.Nameless+r.asked > 0 {
		r.say("the name of a key may be lost: compare this list with the keys of this run in WORK/state.json")
	}
	if awake > 0 {
		return fmt.Errorf("%d test keys do not wait for their deletion", awake)
	}
	return nil
}
