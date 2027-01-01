package ceremony

import (
	"context"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/trustset"
)

// LeftByRevoke is the bundle as a run of revoke that stopped before its record left it: judged without the trust set
// that no record lists, as [Revoke] and [RevokeCompany] judge it when they run again. A caller that only reads uses it,
// so that the person can be offered that run. ok is false for a bundle that holds, and for every other fault.
func LeftByRevoke(ctx context.Context, fsys fsx.FS) (view fsx.FS, insp *history.Inspection, ok bool) {
	view, left, insp, err := inspectForRevoke(ctx, fsys)
	if err != nil || left == "" {
		return nil, nil, false
	}
	dir := trustDir + "/" + left
	st, err := personalstate.ReadFrom(view, insp)
	if err == nil {
		present, err := presentSet(view, st)
		if err != nil {
			return nil, nil, false
		}
		if _, _, made := revocationOfSet(fsys, st, *present, dir); !made {
			return nil, nil, false
		}
		return view, insp, true
	}
	// the set of a certificate root holds its root list: whether it is the one of a revocation, [RevokeCompany] judges
	if _, err := fsx.ReadFile(fsys, dir+"/"+trustset.RootListFile); err != nil {
		return nil, nil, false
	}
	return view, insp, true
}
