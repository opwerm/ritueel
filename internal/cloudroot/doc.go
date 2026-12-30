// Package cloudroot makes the keys of a cloud root in a ceremony (record 0004): it joins the plan and the journal of a
// ceremony with the calls of package cloudkms. Package ceremony calls it for the birth of a company's root in AWS KMS.
//
// # The order
//
// [Make] runs after the attempt was written, because only an open attempt has a journal. For each key it writes a line
// right before the service is asked, a line with the ARN of the key as soon as the service gave it, one for the
// replica, and the line of the key after both were read back. Each line is on the disk before the next call to the
// service and before anything is printed. So whatever stops the run, close can name each key, or say how to find the
// one whose name never came back.
//
// When all keys are made, the session of the ceremony role runs the nine checks on each of them. Make returns no key
// when one check refused or did not run, so a caller has nothing to sign with. A key that is opened runs the nine
// checks again before every signature.
//
// # What it does not do
//
// It holds no credential and looks for none: the caller gives it the two sessions. It asks for no key twice, and it
// deletes none: the holder does that with the deletion role (record 0004, rules 11 and 14). The break-glass role has no
// part in it: the admin role makes the replica, with the final policy.
package cloudroot
