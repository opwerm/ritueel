package app

import (
	"context"
	"slices"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/next"
	"ritueel.id/ritueel/internal/status"
)

// This file is what "Renew for a year" and "Sign an intermediate" do for a certificate root whose key is in AWS KMS: the
// same ceremonies as ritueel apply --ceremony-profile, after the step "Sign in to AWS".

const cloudRealRefused = "This version signs with test keys only, and this root is not marked as a test root. Nothing was changed."

// inCloud reports whether the bundle is a certificate root with its key in AWS KMS.
func inCloud(f *Facts) bool { return f.Root != nil && f.Root.Cloud }

// cloudSignPlan is the plan of "Sign an intermediate" for a root in AWS KMS.
func cloudSignPlan(p SignPlan, root *Facts, realRootCards bool) SignPlan {
	if !root.Test && !realRootCards {
		p.Why = cloudRealRefused
		return p
	}
	p.Rows = List[SignRow]{
		{Title: "Request", Does: "Say which program holds the intermediate: sluis, OpenBao or cert-manager. ritueel shows how to get the request file from it."},
		{Title: "Check", Does: "Open the request. For a plain request you set the limits. Then compare the fingerprint with the one that the service shows."},
		{Title: "Sign", Does: "Sign in to AWS with the ceremony role. Your root signs in AWS KMS after you type its name."},
		{Title: "Answer", Does: "Save the answer. ritueel shows how to install it in the program."},
	}
	p.Ready = "The request file of the service; the sign-in to the ceremony role of your account."
	p.Who = List[SignWho]{{Text: "One person who may sign in to the ceremony role."}}
	p.CanStart = true
	return p
}

// cloudSteps add the sign-in and the signature of a root in AWS KMS.
func (j *signJob) cloudSteps(out *Outline, service string, signed func(*Facts) bool) {
	out.Steps = append(out.Steps, signInWork(j, 2, func(l *Leader) string { return j.dir }, signed, cloudCeremonyKey))
	run := &CloudRunStep{Base: Base{Kind: StepCloudRun, Part: 2, Title: "Sign the certificate of " + service, Needs: "the sign-in to AWS"},
		Run: RunCloudSign, Sure: j.covers()}
	out.Steps = append(out.Steps, Work{View: run, Done: signed, Do: func(ctx context.Context, l *Leader) error {
		f := l.Facts()
		if err := l.testRootOnly(ctx); err != nil {
			return err
		}
		role, err := ceremonyRoleFact(j.dir)
		if err != nil {
			return err
		}
		step := cloudRunStep(2, run.Title, RunCloudSign, f)
		step.Facts = List[CloudFact]{{Name: "What is signed", Text: "The certificate of " + service + ", and a new list of your root."}, role}
		step.Sure = append(j.covers(), "This signature cannot be taken back.", cloudUntried)
		l.Change(step)
		if err := l.settle(ctx, ""); err != nil {
			return err
		}
		if j.answered() {
			return nil
		}
		if err := j.check(ctx, l); err != nil {
			return err
		}
		return l.Ceremony(ctx, Ceremony{Kind: next.CompanyIntermediate, Phase: PhaseRun, Name: l.Facts().Name,
			SignedOut: func() { j.cloud.signedIn = false }})
	}})
}

// ceremonyRoleFact names the role that signs, on the page that asks for the yes.
func ceremonyRoleFact(dir string) (CloudFact, error) {
	s, err := cloudSettings(dir)
	return CloudFact{Name: "Ceremony role", Text: s.CeremonyRole + " is the only one that may sign with the key."}, err
}

// cloudRunStep is the step of a ceremony that signs in AWS KMS.
func cloudRunStep(part int, title, run string, f *Facts) *CloudRunStep {
	return &CloudRunStep{Base: Base{Kind: StepCloudRun, Part: part, Title: title, Needs: "the sign-in to AWS"}, Run: run,
		Account: f.Root.Account, Region: f.Root.Region, ReplicaRegion: f.Root.ReplicaRegion}
}

// cloudRenewPreview is the plan of a renewal that is due.
func cloudRenewPreview(p ChangesPreview, f *Facts, due string) any {
	if !f.Test && !f.realRootCards {
		return p.cannot(cloudRealRefused)
	}
	// the plan is made after the sign-in, and it stops without the request: say so before
	if missingRequest(f) {
		return p.cannot("A certificate of a service is due with your root, and it has no new request. ritueel apply does this renewal: " +
			"give it the request, or name the service with --allow-missing." + due)
	}
	p.Lead = "Renew for a year. ritueel says the new last day before your root signs."
	p.Rows = List[ChangeRow]{
		{Title: "Sign in", Does: "Sign in to AWS in a terminal, with the ceremony role."},
		{Title: "New dates", Does: "Your root signs in AWS KMS, after you type its name. You need no card."},
		{Title: "Machines", Does: "Every machine that trusts your root needs the new certificate: the same key, with a later last day."},
	}
	p.Ready, p.CanStart = "The sign-in to the ceremony role of your account.", true
	return p
}

// missingRequest reports whether an intermediate is due and has no new request, which stops a renewal of the root.
func missingRequest(f *Facts) bool {
	fsys, err := fsx.OpenFS(f.Dir)
	if err != nil {
		return false
	}
	defer func() { _ = fsys.Close() }() // it was opened to read only
	res, err := status.Run(context.Background(), fsys, f.now())
	return err == nil && slices.ContainsFunc(res.Info, func(i status.Info) bool { return i.Code == status.InfoRequestMissing })
}

// cloudOutline are the steps of the renewal of a root in AWS KMS.
func (j *renewJob) cloudOutline() Outline {
	out := Outline{Title: "Renew for a year", Way: wayRoot, Place: placeCloud, Parts: []string{"Renew"}, Later: true}
	renewed := func(f *Facts) bool { return f.Root != nil && f.Open == "" && j.done(f) }
	out.Steps = append(out.Steps, signInWork(j, 0, func(l *Leader) string { return l.s.dir }, renewed, cloudCeremonyKey))
	run := &CloudRunStep{Base: Base{Kind: StepCloudRun, Part: 0, Title: "Renew your root", Needs: "the sign-in to AWS"}, Run: RunCloudRenew}
	// it has no Done: a goal that goes on after the signature still leaves the line about the machines
	out.Steps = append(out.Steps, Work{View: run, Do: func(ctx context.Context, l *Leader) error {
		if !renewed(l.Facts()) {
			if err := j.renewInCloud(ctx, l); err != nil {
				return err
			}
		}
		line := installLeft(l.Facts().Name)
		line.Renewed = true
		l.left = append(l.left, line)
		return nil
	}})
	return out
}

func (j *renewJob) renewInCloud(ctx context.Context, l *Leader) error {
	f := l.Facts()
	if err := l.testRootOnly(ctx); err != nil {
		return err
	}
	role, err := ceremonyRoleFact(l.s.dir)
	if err != nil {
		return err
	}
	if err := l.s.cfg.Keeper.KeepPlan(Plan{Goal: renewID, Owner: l.owner().Name, Dir: l.s.dir, AgreedAt: l.s.cfg.Now(), Root: true}); err != nil {
		return err
	}
	step := cloudRunStep(0, "Renew your root", RunCloudRenew, f)
	step.Facts = List[CloudFact]{{Name: "What is signed", Text: "A new certificate of your root, with the same key, and its list of roots."}, role}
	// the new last day is known when the plan is made, which asks the service; a plan that fails is said by the ceremony
	if f.Open == "" {
		if p, err := l.plan(ctx, Ceremony{Kind: next.CompanyRenewal}); err == nil {
			e := newEnds(p.c.Plan())
			_ = p.bundle.Close()
			if !e.main.IsZero() {
				step.Facts = append(step.Facts, CloudFact{Name: "New last day", Text: dayText(e.main)})
			}
		}
	}
	step.Sure = List[string]{"This signature cannot be taken back.", cloudUntried}
	l.Change(step)
	return l.Ceremony(ctx, Ceremony{Kind: next.CompanyRenewal, Phase: PhaseRun, Name: f.Name,
		SignedOut: func() { j.cloud.signedIn = false }})
}
