// Package statekeys takes the public keys to publish from the verified state of a bundle. It is beside package publish,
// which links nothing that reads a bundle: the publish process gets the keys and no folder.
package statekeys

import (
	"fmt"

	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/publish"
)

// KeysOf are the public keys of a bundle: every main key, a former and a standby one too, or the one with the label. A main key
// that ended is among them, because others must see its end.
func KeysOf(mainKeys []personalstate.MainKey, label string) ([]*publish.Key, error) {
	var out []*publish.Key
	for i := range mainKeys {
		m := &mainKeys[i]
		if label != "" && m.Label != label {
			continue
		}
		k, err := publish.NewKey(m.Label, m.Active, m.Certificate, m.OwnCertificate)
		if err != nil {
			return nil, fmt.Errorf("the public key %s: %w", m.Label, err)
		}
		out = append(out, k)
	}
	return out, nil
}
