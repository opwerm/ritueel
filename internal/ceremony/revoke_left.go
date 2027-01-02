package ceremony

import (
	"context"
	"io"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/rootlist"
	"ritueel.id/ritueel/internal/trustset"
)

// StoppedRevoke is a run of revoke that stopped between its trust set and its record. An older copy of a bundle, which misses
// the newest record of a revoke, looks the same: in both the end of the key stands half way.
type StoppedRevoke struct {
	// Label is the key that it ends, and Set the folder of the trust set that no record lists.
	Label, Set string
	// Reasons are the reasons for which the same set is made. The set of a root key says why the key ends only when it has a
	// CRL: without one Reasons are both, and only the person knows the right one.
	Reasons []openpgp.Reason
}

// LeftByRevoke is the bundle as a run of revoke that stopped before its record left it: judged without the trust set
// that no record lists, as [Revoke] and [RevokeCompany] judge it when they run again. A caller that only reads uses it,
// so that the person can be offered that run. left is nil for a bundle that holds, and for every other fault: the set must
// be, byte for byte or by its signatures, the one that the end of one active key makes.
func LeftByRevoke(ctx context.Context, fsys fsx.FS) (view fsx.FS, insp *history.Inspection, left *StoppedRevoke) {
	view, name, insp, err := inspectForRevoke(ctx, fsys)
	if err != nil || name == "" {
		return nil, nil, nil
	}
	dir := trustDir + "/" + name
	if st, err := personalstate.ReadFrom(view, insp); err == nil {
		present, err := presentSet(view, st)
		if err != nil {
			return nil, nil, nil
		}
		k, reason, made := revocationOfSet(fsys, st, *present, dir)
		if !made {
			return nil, nil, nil
		}
		return view, insp, &StoppedRevoke{Label: k.Label, Set: dir, Reasons: []openpgp.Reason{reason}}
	}
	if left = stoppedCompanyRevoke(ctx, fsys, dir); left == nil {
		return nil, nil, nil
	}
	return view, insp, left
}

// stoppedCompanyRevoke is the end of the root key whose trust set stands in dir, nil when [RevokeCompany] would not take that
// set as its own. The root list of the set holds the removal authorisation of the key, which is the file that a person gives.
func stoppedCompanyRevoke(ctx context.Context, fsys fsx.FS, dir string) *StoppedRevoke {
	data, err := fsx.ReadFile(fsys, dir+"/"+trustset.RootListFile)
	if err != nil {
		return nil
	}
	list, err := rootlist.ParseList(data)
	if err != nil || len(list.Removals) != 1 {
		return nil
	}
	gone := list.Removals[0]
	var left *StoppedRevoke
	for _, reason := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
		// the judge reads only: nothing is written through this Writer, and nobody is asked
		p, err := judgeCompanyRevoke(ctx, CompanyRevokeIn{Writer: &fsx.Writer{FS: fsys}, Env: Env{Out: NewConsole(io.Discard, io.Discard)},
			Label: gone.Label, Reason: reason, Removal: []byte(gone.Authorisation), looks: true}, list.SignedAt)
		if err != nil || p.stands == nil || p.draft.SetDir() != dir {
			continue
		}
		if left == nil {
			left = &StoppedRevoke{Label: p.key.Label, Set: dir}
		}
		left.Reasons = append(left.Reasons, reason)
	}
	return left
}
