package openpgp

// CheckRevokedForTest is checkRevoked.
func CheckRevokedForTest(own []byte, reason Reason) error { return checkRevoked(own, reason) }
