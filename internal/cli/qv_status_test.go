//go:build linux

package cli

import "testing"

// TestQvStatus tries to make status lie. The adoptions are made once, here, and every group of cases works on copies.
func TestQvStatus(t *testing.T) {
	fx := rcAdopt(t, 0)
	t.Run("A3_attempts", func(t *testing.T) { qvAttempts(t, fx) })
	fx2 := rcAdopt(t, 1)
	t.Run("C_reports", func(t *testing.T) { qvReports(t, fx, fx2) })
	t.Run("C_planted", func(t *testing.T) { qvPlanted(t, fx) })
	t.Run("C_many", func(t *testing.T) { qvManyReports(t, fx) })
	t.Run("D_nothing_written", func(t *testing.T) { qvNothingWritten(t, fx) })
	t.Run("D_parent", func(t *testing.T) { qvParentReadOnly(t, fx) })
	t.Run("A4_read_faults", func(t *testing.T) { qvReadFaults(t, fx) })
	t.Run("G_usage", func(t *testing.T) { qvUsage(t, fx) })
	t.Run("E_hostile_key", func(t *testing.T) { qvHostileKey(t, fx) })
	t.Run("F_others", func(t *testing.T) { qvOthers(t, fx) })
	t.Run("A5_misc", func(t *testing.T) { qvMisc(t, fx) })
	t.Run("A6_closed", func(t *testing.T) { qvClosedAttempts(t, fx) })
	t.Run("D_decided_window", func(t *testing.T) { qvDecidedWindow(t, fx) })
	t.Run("D_decided_walk", func(t *testing.T) { qvDecidedWalk(t, fx) })
	t.Run("B_folders_that_are_not", func(t *testing.T) { qvFoldersThatAreNot(t, fx) })
	t.Run("B_files_stand", func(t *testing.T) { qvFilesStand(t, fx) })
	t.Run("A2_records", func(t *testing.T) { qvFalseComfortRecords(t, fx) })
	t.Run("A_false_comfort_history", func(t *testing.T) { qvFalseComfortHistory(t, fx) })
}
