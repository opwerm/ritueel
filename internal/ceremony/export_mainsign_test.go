package ceremony

// HeldRootPIN is the slice that holds the PIN of the signer, so that a test can see that it is wiped.
func HeldRootPIN(r *RootSigner) []byte { return r.pin }
