package wanted_test

import (
	"strings"
	"testing"
)

// The break-glass role and the deletion role of the block aws_kms: both or neither, each a role of the account.
func TestTheTwoLaterRolesOfAnAwsKmsBlock(t *testing.T) {
	account := strings.Repeat("1234", 3)
	role := func(name string) string { return "arn:aws:iam::" + account + ":role/" + name }
	block := goodSettings + "aws_kms:\n  account: \"" + account + "\"\n  region: eu-west-1\n  replica_region: eu-central-1\n" +
		"  admin_role: " + role("a") + "\n  ceremony_role: " + role("b") + "\n"
	glass, deletion := "  break_glass_role: "+role("c")+"\n", "  deletion_role: "+role("d")+"\n"

	if s := mustSettings(t, block); s.KMS.BreakGlassRole != "" || s.KMS.DeletionRole != "" {
		t.Errorf("a block without the two roles gives %+v", s.KMS)
	}
	if s := mustSettings(t, block+glass+deletion); s.KMS.BreakGlassRole != role("c") || s.KMS.DeletionRole != role("d") {
		t.Errorf("the two roles are %+v", s.KMS)
	}
	_ = refuseSettings(t, block+glass, 10, "stand together")
	_ = refuseSettings(t, block+deletion, 10, "stand together")
	other := strings.Replace(deletion, account, strings.Repeat("4321", 3), 1)
	_ = refuseSettings(t, block+glass+other, 17, "aws_kms.deletion_role is a role in the account")
	_ = refuseSettings(t, block+"  break_glass_role: \"\"\n"+deletion, 16, "aws_kms.break_glass_role is a role ARN")
}
