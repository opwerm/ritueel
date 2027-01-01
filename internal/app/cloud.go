package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/wanted"
)

// This file is what every goal with a key in AWS KMS shares: the sessions, the step "Sign in to AWS", and the words for the
// keys that a stop leaves in the account. ritueel asks for no secret of AWS, keeps none and shows none. The person signs in
// with the tools of AWS in a terminal and names the profile, as the flags --admin-profile and --ceremony-profile of
// ritueel apply do.

// CloudConnect takes the sessions in the cloud key service. A member that is nil is the real one of package cloudkms, which
// refuses in a test binary. Only tests set it: a release of the program has no way to name another service.
type CloudConnect struct {
	Admin    func(ctx context.Context, s cloudkms.Settings, profile string) (cloudkms.Admin, error)
	Ceremony func(ctx context.Context, s cloudkms.Settings, profile string) (*cloudkms.Ceremony, error)
	// SigningAdmin takes the session of the admin role of a signing key of a software key.
	SigningAdmin func(ctx context.Context, s cloudkms.SigningSettings, profile string) (cloudkms.SigningAdmin, error)
	// Pause waits between two tries of a check that did not run; nil is the clock.
	Pause func(ctx context.Context, d time.Duration) error
}

func (c CloudConnect) filled() CloudConnect {
	if c.Admin == nil {
		c.Admin = cloudkms.ConnectAdmin
	}
	if c.Ceremony == nil {
		c.Ceremony = cloudkms.ConnectCeremony
	}
	if c.SigningAdmin == nil {
		c.SigningAdmin = cloudkms.ConnectSigningAdmin
	}
	return c
}

// cloudAccess is what a goal knows of the sessions: the names of the profiles, in memory only. A goal that goes on in another
// program asks them again.
type cloudAccess struct {
	admin, ceremony string
	// signedIn is true once the person said yes to the sessions that ritueel found.
	signedIn bool
}

// cloudJob is a job whose ceremonies need sessions in the cloud key service.
type cloudJob interface{ access() *cloudAccess }

// sessions are those of the ceremonies, made from the profiles.
func (c CloudConnect) sessions(a cloudAccess) ceremony.CloudSessions {
	c = c.filled()
	return ceremony.CloudSessions{
		Admin: func(ctx context.Context, s cloudkms.Settings) (cloudkms.Admin, error) {
			return c.Admin(ctx, s, a.admin)
		},
		Ceremony: func(ctx context.Context, s cloudkms.Settings) (*cloudkms.Ceremony, error) {
			return c.Ceremony(ctx, s, a.ceremony)
		},
		SigningAdmin: func(ctx context.Context, s cloudkms.SigningSettings) (cloudkms.SigningAdmin, error) {
			return c.SigningAdmin(ctx, s, a.admin)
		},
		Pause: c.Pause,
	}
}

// cloudSheet is the sheet of a root in AWS KMS: it has no card, and says where its key is.
func cloudSheet(key KeyFacts, f *Facts) KeyFacts {
	key.Place, key.Names, key.Things = placeCloud, List[string]{cloudKeyName}, List[Thing]{cloudKeyThing()}
	key.Cloud = &KeyCloud{Account: f.Root.Account, Region: f.Root.Region, ReplicaRegion: f.Root.ReplicaRegion}
	return key
}

/* ---- the words ---- */

// The keys of the roles that a step can need, as the act "aws-profiles" and the page name them.
const (
	cloudAdminKey    = "admin"
	cloudCeremonyKey = "ceremony"
)

// StepCloudSignIn is the step "Sign in to AWS". StepCloudRun is a ceremony that works in AWS KMS.
const (
	StepCloudSignIn = "aws-sign-in"
	StepCloudRun    = "aws-run"
)

// CloudSignInStep names the account, the Regions and the roles that the step needs a session of.
type CloudSignInStep struct {
	Base
	Account       string          `json:"account"`
	Region        string          `json:"region"`
	ReplicaRegion string          `json:"replicaRegion"`
	Roles         List[CloudRole] `json:"roles"`
}

// CloudRole is a role that the step needs a session of.
type CloudRole struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	ARN  string `json:"arn"`
	Does string `json:"does"`
}

// CloudNow is the state of the step "Sign in to AWS". Sessions are the ones that ritueel found, which the person looks at
// before they say yes.
type CloudNow struct {
	Profiles map[string]string  `json:"profiles"`
	Sessions List[CloudSession] `json:"sessions"`
	Problem  string             `json:"problem,omitempty"`
}

// CloudSession is the session of a profile: whose it is, as the service says.
type CloudSession struct {
	Key     string `json:"key"`
	Profile string `json:"profile"`
	Who     string `json:"who"`
}

// CloudRunStep is a ceremony that works in AWS KMS: what it does, and where.
type CloudRunStep struct {
	Base
	Run           string          `json:"run"`
	Account       string          `json:"account"`
	Region        string          `json:"region"`
	ReplicaRegion string          `json:"replicaRegion"`
	Facts         List[CloudFact] `json:"facts"`
	Sure          List[string]    `json:"sure"`
}

// CloudFact is one line of a [CloudRunStep].
type CloudFact struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// The runs of a [CloudRunStep].
const (
	RunCloudRoot  = "cloud-root"
	RunCloudRenew = "cloud-renew"
	RunCloudSign  = "cloud-sign"
)

// StopSignedOut is a stop because the session in AWS ended or is not one of the role.
const StopSignedOut = "signed-out"

const (
	signedOutWords = "The session in AWS has ended, or it is not one of the role. Sign in again in a terminal, then try again."
	noSessionWords = "ritueel finds no session with the profile %s. Sign in with it in a terminal, and look again."
	wrongRoleWords = "The profile %s gives no live session of the %s in the account %s. Sign in to that role, and look again."
	noAnswerWords  = "AWS gave no answer that ritueel can use. Look at the network, and try again."
	keysLeftTitle  = "A key may be left in your AWS account"
)

// signedOut reports whether the error is that of a session that is not there, has ended or is of another role.
func signedOut(err error) bool {
	var refusal *cloudkms.Refusal
	var call *cloudkms.CallError
	return slices.Contains(reasonsOf(err), string(cloudkms.CodeSession)) ||
		errors.As(err, &refusal) && refusal.Code == cloudkms.CodeSession ||
		errors.As(err, &call) && strings.HasPrefix(call.Code, "ExpiredToken") ||
		errors.Is(err, cloudkms.ErrNoCredentials)
}

/* ---- the step "Sign in to AWS" ---- */

// profileName is what ritueel takes as the name of a profile: the command that the page shows can be pasted into a terminal.
var profileName = regexp.MustCompile(`^[A-Za-z0-9_.@+-]{1,64}$`)

// cloudSettings are the settings of the block aws_kms of the bundle.
func cloudSettings(dir string) (cloudkms.Settings, error) {
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return cloudkms.Settings{}, err
	}
	defer func() { _ = fsys.Close() }()
	s, err := wanted.LoadSettings(fsys)
	if err != nil {
		return cloudkms.Settings{}, err
	}
	if s.KMS == nil {
		return cloudkms.Settings{}, errors.New("app: the folder names no account of AWS")
	}
	k := s.KMS
	return cloudkms.Settings{Account: k.Account, Region: k.Region, ReplicaRegion: k.ReplicaRegion, AdminRole: k.AdminRole,
		CeremonyRole: k.CeremonyRole, BreakGlassRole: k.BreakGlassRole, DeletionRole: k.DeletionRole}, nil
}

// signInWork is the step "Sign in to AWS" for the roles of keys, for any goal with a key in AWS KMS. bundle gives the
// folder whose settings name the account, and done reports whether the goal needs no session any more.
func signInWork(j cloudJob, part int, bundle func(l *Leader) string, done func(*Facts) bool, keys ...string) Work {
	step := &CloudSignInStep{Base: Base{Kind: StepCloudSignIn, Part: part, Title: "Sign in to AWS", Needs: "a terminal on this computer"}}
	return Work{View: step,
		Done: func(f *Facts) bool { return j.access().signedIn || done != nil && done(f) },
		Do:   func(ctx context.Context, l *Leader) error { return l.signInToCloud(ctx, j, bundle(l), *step, keys) }}
}

// roleOf is the role of a key, with its words.
func roleOf(s cloudkms.Settings, key string) CloudRole {
	if key == cloudAdminKey {
		return CloudRole{Key: key, Name: "admin role", ARN: s.AdminRole, Does: "It makes the keys and reads them. It never signs."}
	}
	return CloudRole{Key: key, Name: "ceremony role", ARN: s.CeremonyRole, Does: "It is the only one that may sign with a key."}
}

func (l *Leader) signInToCloud(ctx context.Context, j cloudJob, dir string, step CloudSignInStep, keys []string) error {
	s, err := cloudSettings(dir)
	if err != nil {
		return err
	}
	step.Account, step.Region, step.ReplicaRegion = s.Account, s.Region, s.ReplicaRegion
	for _, k := range keys {
		step.Roles = append(step.Roles, roleOf(s, k))
	}
	l.Change(&step)
	a := j.access()
	var found []CloudSession
	problem := ""
	for {
		now := Now{Phase: PhaseForm, Cloud: &CloudNow{Profiles: map[string]string{cloudAdminKey: a.admin, cloudCeremonyKey: a.ceremony},
			Sessions: found, Problem: problem}}
		takes := []string{actCloudProfiles}
		if len(found) > 0 {
			takes = append(takes, actCloudYes, actCloudOther)
		}
		act, err := l.Form(ctx, now, takes...)
		if err != nil {
			return err
		}
		switch act.word {
		case actCloudYes:
			a.signedIn = true
			return nil
		case actCloudOther:
			found, problem = nil, ""
			continue
		}
		a.admin, a.ceremony = act.profiles[cloudAdminKey], act.profiles[cloudCeremonyKey]
		l.Show(Now{Phase: PhaseWork})
		found, problem = l.askSessions(ctx, s, *a, keys)
		// the settings of a root that is being made are those that the person typed, and may be wrong
		if _, making := j.(*cloudRootJob); making && problem != "" {
			problem += cloudFixedSignIn
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// askSessions asks the service whose session each profile gives. It makes nothing and signs nothing.
func (l *Leader) askSessions(ctx context.Context, s cloudkms.Settings, a cloudAccess, keys []string) ([]CloudSession, string) {
	conn := l.s.cfg.Cloud.filled()
	var out []CloudSession
	for _, key := range keys {
		profile, role := a.ceremony, "ceremony role"
		if key == cloudAdminKey {
			profile, role = a.admin, "admin role"
		}
		if !profileName.MatchString(profile) {
			return nil, badProfile(role)
		}
		var who string
		var err error
		if key == cloudAdminKey {
			var admin cloudkms.Admin
			if admin, err = conn.Admin(ctx, s, profile); err == nil {
				who, err = admin.Session(ctx)
			}
		} else {
			var c *cloudkms.Ceremony
			if c, err = conn.Ceremony(ctx, s, profile); err == nil {
				who, err = c.Session(ctx)
			}
		}
		if err != nil {
			return nil, l.sessionProblem(err, profile, role, s.Account)
		}
		out = append(out, CloudSession{Key: key, Profile: profile, Who: who})
	}
	return out, ""
}

// badProfile is what a person reads about a name that is not the name of a profile.
func badProfile(role string) string {
	return "Type the name of the profile for the " + role + ". It has letters, digits, and . _ @ + -, and no space."
}

// sessionProblem is what a person reads about a session that could not be looked at.
func (l *Leader) sessionProblem(err error, profile, role, account string) string {
	var address *cloudkms.AddressError
	switch {
	case errors.Is(err, cloudkms.ErrNoCredentials):
		return fmt.Sprintf(noSessionWords, profile)
	case errors.As(err, &address):
		return "The settings of AWS on this computer send the calls to another address than AWS: " + address.Where +
			". Take that setting away, and look again."
	case signedOut(err):
		return fmt.Sprintf(wrongRoleWords, profile, role, account)
	}
	l.s.cfg.Fault(&Unworded{err})
	return noAnswerWords
}

/* ---- the keys that a stop leaves ---- */

// keysLeft are the lines of the command ritueel close about the keys that the open ceremony of the bundle may have left in
// the account, with their ARNs or the tags to look for. It writes nothing: the close is not confirmed, and asks the service
// nothing.
func keysLeft(ctx context.Context, env ceremony.Env, dir, open string) []string {
	var said strings.Builder
	env.Out = ceremony.NewConsole(&said, io.Discard)
	_ = change(dir, func(w *fsxWriter) error {
		_, _ = ceremony.Close(ctx, ceremony.CloseIn{Writer: w, Env: env, Ceremony: open, Reason: "the run stopped",
			Confirm: ceremony.Confirm{Flag: true}})
		return nil
	})
	out := cloudKeyLines(strings.Split(said.String(), "\n"))
	for i := range out {
		out[i] = strings.ReplaceAll(out[i], `\x20`, " ") // the place of a key is escaped for a terminal
	}
	return out
}

// cloudKeyLines picks from the words of a close what names a key in the account.
func cloudKeyLines(lines []string) []string {
	var out []string
	within := false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "the attempt is of the birth of the root"):
			within = true
		case strings.HasPrefix(l, "the journal of signatures"):
			within = false
		}
		if within || strings.HasPrefix(l, "each key costs money") {
			out = append(out, l)
		}
	}
	if !slices.ContainsFunc(out, func(l string) bool { return strings.HasPrefix(l, "each key costs money") }) {
		return signingKeyLines(lines) // no key of a root was asked for
	}
	return out
}

// signingKeyLines picks from the words of a close what names the signing key of a software key in the account, and how its
// holder ends a key that no ceremony will use. Nothing when AWS was not asked for the key.
func signingKeyLines(lines []string) []string {
	var out []string
	within, asked := false, false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "the signing key was made:"), strings.HasPrefix(l, "the cloud key service was asked for the signing key"):
			within, asked = true, true
		case strings.HasPrefix(l, "look at the audit trail of the account first"), strings.Contains(l, " schedule its deletion with the role "):
			out = append(out, l)
		}
		if within {
			out = append(out, l)
			within = !strings.HasPrefix(l, "a key costs money") && !strings.Contains(l, " stands: the next apply binds")
		}
	}
	if !asked {
		return nil
	}
	return out
}
