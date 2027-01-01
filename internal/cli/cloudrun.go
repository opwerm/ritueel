package cli

import (
	"context"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/cloudkms"
	"ritueel.id/ritueel/internal/next"
)

// The flags of an apply of a company's root in AWS KMS, the first of them also of a signing key there. Each names a profile of the caller's own AWS configuration, whose
// session is one of the role: ritueel takes no role itself and reads no other credential.
const (
	flagAdminProfile    = "admin-profile"
	flagCeremonyProfile = "ceremony-profile"
)

// The usage errors of apply of a company's root in AWS KMS.
const (
	cloudKeyDir        = "this apply is of a company's root in AWS KMS, and it reads and writes no key file: leave --key-dir out"
	cloudCardPort      = "this apply is of a company's root in AWS KMS, and it uses no card: leave --card-port out"
	cloudNoDescriptor  = "this apply is of a company's root in AWS KMS, and it asks for no passphrase and no PIN: leave --passphrase-fd out"
	cloudImport        = "a company's root in AWS KMS is made there, and no key is imported: leave --import out"
	cloudRevocationDir = "apply of the birth of a root in AWS KMS needs --revocation-dir DIR, the folder for the revocation files and the removal authorisation; make it first, outside the bundle and its work tree"
	cloudAdminProfile  = "apply of the birth of a root in AWS KMS needs --admin-profile NAME, the profile of your AWS configuration whose session is one of the admin role of ritueel.yaml: " +
		"the keys are made with it, and the ceremony role signs with another session"
	cloudNoAdmin    = "--admin-profile is for the birth of a company's root in AWS KMS and for a signing key there, and this apply makes and binds no key of AWS KMS: leave the flag out"
	cloudNoCeremony = "--ceremony-profile is for the ceremonies of a company's root in AWS KMS, and this apply is none of them: leave the flag out"
	cloudPlanAsks   = "the plan of the birth of a root in AWS KMS asks the service nothing: leave --admin-profile and --ceremony-profile out, and give them to the apply that runs it"
	cloudSignAsks   = "the plan of a new signing key in AWS KMS asks the service nothing: leave --admin-profile out, and give it to the apply that runs it"
)

// CloudAdminConnector is the form of [cloudkms.ConnectAdmin].
type CloudAdminConnector func(ctx context.Context, s cloudkms.Settings, profile string) (cloudkms.Admin, error)

// CloudCeremonyConnector is the form of [cloudkms.ConnectCeremony].
type CloudCeremonyConnector func(ctx context.Context, s cloudkms.Settings, profile string) (*cloudkms.Ceremony, error)

// CloudSigningAdminConnector is the form of [cloudkms.ConnectSigningAdmin].
type CloudSigningAdminConnector func(ctx context.Context, s cloudkms.SigningSettings, profile string) (cloudkms.SigningAdmin, error)

// goalCloud is what a goal command takes its sessions in AWS KMS with. The zero value is the real service.
func goalCloud(c *Call) app.CloudConnect {
	return app.CloudConnect{Admin: c.Env.CloudAdmin, Ceremony: c.Env.CloudCeremony, SigningAdmin: c.Env.CloudSigningAdmin, Pause: c.Env.CloudPause}
}

// cloudSessions are the sessions of an apply, from the profiles that its flags name. An empty profile is the caller's
// standard chain.
func cloudSessions(c *Call) ceremony.CloudSessions {
	admin, of, signing := c.Env.CloudAdmin, c.Env.CloudCeremony, c.Env.CloudSigningAdmin
	if signing == nil {
		signing = cloudkms.ConnectSigningAdmin
	}
	if admin == nil {
		admin = cloudkms.ConnectAdmin
	}
	if of == nil {
		of = cloudkms.ConnectCeremony
	}
	return ceremony.CloudSessions{
		Admin: func(ctx context.Context, s cloudkms.Settings) (cloudkms.Admin, error) {
			return admin(ctx, s, c.FlagString(flagAdminProfile))
		},
		Ceremony: func(ctx context.Context, s cloudkms.Settings) (*cloudkms.Ceremony, error) {
			return of(ctx, s, c.FlagString(flagCeremonyProfile))
		},
		SigningAdmin: func(ctx context.Context, s cloudkms.SigningSettings) (cloudkms.SigningAdmin, error) {
			return signing(ctx, s, c.FlagString(flagAdminProfile))
		},
		Pause: c.Env.CloudPause,
	}
}

// judgeCloudFlags refuses the two profiles for a ceremony that does not take them. planOnly is apply --plan-only.
func judgeCloudFlags(c *Call, k *next.Ceremony, planOnly bool) error {
	admin, of := c.FlagSet(flagAdminProfile), c.FlagSet(flagCeremonyProfile)
	birth := k.Kind() == next.CloudRoot
	switch {
	case birth && planOnly && (admin || of):
		return UsageError{Msg: cloudPlanAsks}
	case planOnly && admin && k.MakesCloudKey():
		return UsageError{Msg: cloudSignAsks}
	case !birth && admin && !k.BindsCloudKey():
		return UsageError{Msg: cloudNoAdmin}
	case !k.InCloud() && of:
		return UsageError{Msg: cloudNoCeremony}
	}
	return nil
}

// cloudRunIn gives the run of a ceremony of a root in AWS KMS its sessions. It judges the command line before
// any session is taken. Nobody is asked for a secret: the confirmation is the one question.
func cloudRunIn(r *applyRun) error {
	c := r.c
	birth := r.k.Kind() == next.CloudRoot
	switch {
	case c.FlagSet(flagKeyDir):
		return UsageError{Msg: cloudKeyDir}
	case c.FlagSet(flagCardPort):
		return UsageError{Msg: cloudCardPort}
	case c.FlagSet(flagPassphraseFD):
		return UsageError{Msg: cloudNoDescriptor}
	case c.FlagSet(flagImport):
		return UsageError{Msg: cloudImport}
	case birth && c.FlagString(flagRevocationDir) == "":
		return UsageError{Msg: cloudRevocationDir}
	case birth && c.FlagString(flagAdminProfile) == "":
		return UsageError{Msg: cloudAdminProfile}
	}
	r.in.Env.Cloud = cloudSessions(c)
	r.in.EndNotices = c.FlagString(flagRevocationDir)
	return nil
}
