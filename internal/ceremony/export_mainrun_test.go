package ceremony

import (
	"context"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
)

// The steps of the run of a birth, each alone, for the checks that no whole run reaches.

// BirthRun is the run of a birth that has begun and done nothing else.
type BirthRun struct{ s *mainRun }

func NewBirthRun(ctx context.Context, in RunIn) (*BirthRun, error) {
	s := &mainRun{run: &run{ctx: ctx, in: in}}
	if err := s.beginKind(kindMainKeys); err != nil {
		return nil, err
	}
	s.birth = s.plan.MainKeyBirth
	return &BirthRun{s}, nil
}

// Judge judges the bundle, for the plan of the birth as alter changes what it says of the adopted key.
func (b *BirthRun) Judge(alter func(*files.MainKeyAdopted)) error {
	if alter != nil {
		birth, adopted := *b.s.plan.MainKeyBirth, *b.s.plan.MainKeyBirth.Adopted
		alter(&adopted)
		birth.Adopted = &adopted
		b.s.birth = &birth
	}
	return b.s.judge()
}

// JudgePresent reads the state, lets change alter the bundle, and judges the present trust set.
func (b *BirthRun) JudgePresent(change func(setDir string)) error {
	fsys := b.s.in.Writer.FS
	st, err := personalstate.Read(context.Background(), fsys)
	if err != nil {
		return err
	}
	change(st.SetDir)
	return b.s.judgePresent(fsys, st)
}

// WholeSet judges the bundle, lets alter change the present set, and makes the whole new set with no file of the new
// key but the one with the name of taken, when that is not empty.
func (b *BirthRun) WholeSet(alter func(*MainSetIn), taken string) error {
	if err := b.s.judge(); err != nil {
		return err
	}
	dir := trustDir + "/" + personalset.SetName(*b.s.plan.Plan.TrustSequence, digestHex(b.s.certifierFile()))
	b.s.made = &MainKeyMade{SetDir: dir}
	if taken != "" {
		b.s.made.Files = []MainKeyFile{{Path: dir + "/" + taken, Data: []byte("x")}}
	}
	if alter != nil {
		alter(b.s.present)
	}
	return b.s.wholeSet()
}

// CheckBirth is the check after the record of a birth that ended, as if it had made the key with the fingerprint.
func (b *BirthRun) CheckBirth(made string) error {
	fsys := b.s.in.Writer.FS
	rb, err := fsx.ReadFile(fsys, historyDir+"/"+b.s.plan.Name+"/"+files.RecordFile)
	if err != nil {
		return err
	}
	rep, err := history.Check(context.Background(), fsys)
	if err != nil {
		return err
	}
	b.s.recordsBefore = rep.Records - 1
	b.s.made = &MainKeyMade{Keys: []MainKeyBorn{{Fingerprint: made}}}
	_, err = b.s.checkBirth(rb)
	return err
}

// OutsideFiles runs up to the attempt and says for how many revocation files the folder was tried.
func (b *BirthRun) OutsideFiles() (int, error) {
	defer b.s.release()
	err := b.s.prepare()
	return b.s.outside.files, err
}
