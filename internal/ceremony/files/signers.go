package files

import "fmt"

// A ceremony of several keys of a root, such as the birth of a person's main keys on root cards, has no one root: its
// plan and its record leave out root, and each signature names in key the label of the key that makes it. Every other
// plan and record that signs has root; a key that one of them has in a signature is the fingerprint of that key.

// SignerLabel is the label that a signature of a plan or of a record names its key by, and false for a signature
// with no key, or with a key that is not a label.
func SignerLabel(entry any) (string, bool) {
	m, _ := entry.(map[string]any)
	s, _ := m["key"].(string)
	if (checker{}).label("key", s) != nil {
		return "", false
	}
	return s, true
}

// signers holds the root and the signatures of a plan or of a record to one of the two forms. The form with the
// labels is read only with the switch of the born keys on.
func (c checker) signers(root *PlanRoot, sigs []any) error {
	for i, e := range sigs {
		_, byLabel := SignerLabel(e)
		why := ""
		switch {
		case byLabel && !readBornCardKeys:
			why = "names a key by its label, which is not written by this version"
		case byLabel && root != nil:
			why = "names a key by its label beside a root: a file has one of the two"
		case !byLabel && root == nil:
			why = "the file has no root, and this signature names no key by its label: a file has one of the two"
		}
		if why != "" {
			return formatError(c.what, fmt.Sprintf("signatures[%d].key", i), "%s", why)
		}
	}
	return nil
}
