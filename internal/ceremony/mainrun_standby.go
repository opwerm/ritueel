package ceremony

import (
	"bytes"
	"context"
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/personalstate"
)

// This file is what the run of a birth does more when the published key certifies it on its card, for one new standby key
// (record 0008, rule 34) and for a new pair (record 0035): the present trust set, the proof of the PIN of the published
// key and the whole new set.

// judgePresent reads the newest trust set, which holds the published key, and holds it to the rules of a set.
func (s *mainRun) judgePresent(fsys fsx.FS, st *personalstate.State) error {
	present, err := presentSet(fsys, st)
	if err == nil {
		_, err = judgeMainSet(present.Dir, present.Files, present.Sequence, present.Listed, present.Keys)
	}
	if err != nil {
		return ownErr(err, "the present trust set does not read: %s", causeText(err))
	}
	s.present = present
	return nil
}

// certifierFile is the certificate of the published key in the present trust set.
func (s *mainRun) certifierFile() []byte {
	return s.present.Files[s.birth.Certifier.Fingerprint+personalset.CertificateExt]
}

// askStandby asks for the passphrase of the sealed file of the new key's card and for the touch that proves its
// management key, then the PIN of the published key, whose card is closed again and needs no touch before its
// signatures, then the PIN of the new key's card, then the passphrase of the key file of the adopted key when the plan
// names it. No key is made.
func (s *mainRun) askStandby() error {
	if err := s.openSealedKey(0); err != nil {
		return err
	}
	if err := s.proveManagementKey(0); err != nil {
		return err
	}
	if err := s.proveCertifier(); err != nil {
		return err
	}
	if err := s.provePIN(0); err != nil {
		return err
	}
	if s.birth.Adopted == nil {
		return nil
	}
	return s.openAdopted()
}

// certifierAsk asks for the PIN of the published key and keeps a copy of the answer, which the make step needs.
type certifierAsk struct{ s *mainRun }

func (a certifierAsk) PIN(ctx context.Context, card, serial string) ([]byte, error) {
	typed, err := a.s.in.MainKeys.Prompts.PIN(ctx, card, serial)
	clear(a.s.certPIN)
	a.s.certPIN = slices.Clone(typed)
	if err == nil {
		// the person took time, and a card may be gone
		err = a.s.bringCards()
	}
	return typed, err
}

// proveCertifier proves the PIN of the published key: its card is read, holds that key, takes the PIN once and is
// closed. Nothing on it is changed.
func (s *mainRun) proveCertifier() error {
	c := s.birth.Certifier
	own, _, err := openpgp.SplitCertifications(s.certifierFile())
	if err != nil {
		return ownErr(err, "the certificate of the key %s does not read; %s", jsonset.EscapeExact(c.Label), mainRunNothing)
	}
	in := RootSignerIn{Card: c.Card, Serial: c.Serial, Row: int(c.Row), Certificate: own, MinFirmware: s.rootCerts.Policy.MinFirmware,
		Touches: certifierSignatures(s.plan.MainKeySignatures, c.Label), Prompts: certifierAsk{s}, Say: s.console.Err}
	if open := s.in.MainKeys.Sign; open != nil {
		in.Open = func(ctx context.Context, serial uint32, row int) (RootSignCard, error) {
			card, err := open(ctx, serial, row)
			if err != nil {
				return nil, err
			}
			root, ok := card.(RootSignCard)
			if !ok {
				_ = card.Close()
				return nil, ownf("the card that was opened cannot be read")
			}
			return root, nil
		}
	}
	signer, err := NewRootSigner(in)
	if err != nil {
		return err
	}
	s.signer = signer
	if err := s.bringCards(); err != nil {
		return err
	}
	return signer.Prove(s.ctx)
}

// certifiedIn is the input of the make step for a birth that the published key certifies: the cards of the new keys are
// opened by the make step, and every PIN is proven already.
func (s *mainRun) certifiedIn() ([]MainKeyCard, *MainKeyCertifierIn) {
	cards := make([]MainKeyCard, len(s.birth.Keys))
	for i := range cards {
		cards[i] = MainKeyCard{PIN: s.pins[i], ManagementKey: s.keys[i], Proven: true, Doomed: s.old.doomed[i], Named: s.old.named,
			OpenBirth: func(ctx context.Context) (MainKeyBirthCard, error) { return s.birthCard(ctx, i) },
			Sign:      func(ctx context.Context) (MainKeySignCard, error) { return s.signCard(ctx, i) },
		}
	}
	return cards, &MainKeyCertifierIn{Certificate: s.certifierFile(), PIN: s.certPIN, proven: s.signer}
}

// wholeSet adds to the files that were made every other file of the present trust set, byte for byte, and judges the
// whole new set as the history does. Nothing is written before it passes.
func (s *mainRun) wholeSet() error {
	dir, present := s.made.SetDir, s.present
	next := map[string][]byte{}
	for name, data := range present.Files {
		next[name] = bytes.Clone(data)
	}
	keys := slices.Clone(present.Keys)
	for _, f := range s.made.Files {
		if name, ok := strings.CutPrefix(f.Path, dir+"/"); ok {
			if _, taken := next[name]; taken {
				return ownf("the new file %s is one of the present trust set, and no file of it changes", jsonset.EscapeExact(name))
			}
			next[name] = f.Data
		}
		if strings.HasSuffix(f.Path, "/"+files.RootJSONFile) {
			root, err := files.ReadRootJSON(f.Data)
			if err != nil {
				return ownErr(err, "the root.json of the new key does not read")
			}
			k := personalset.MainKey{Label: root.Label, Fingerprint: root.OpenPGPFingerprint, VouchedBy: root.VouchedBy}
			if root.Vouches != nil {
				k.VouchSHA256 = root.Vouches.OpenPGPSHA256
			}
			keys = append(keys, k)
		}
	}
	listed := map[string]string{}
	for name, data := range next {
		listed[name] = digestHex(data)
	}
	if _, err := judgeMainSet(dir, next, *s.plan.Plan.TrustSequence, listed, keys); err != nil {
		return ownErr(err, "the whole new trust set does not pass the rules of a set with several keys: %v", err)
	}
	for name := range present.Files {
		s.made.Files = append(s.made.Files, MainKeyFile{Path: dir + "/" + name, Data: next[name]})
	}
	slices.SortFunc(s.made.Files, func(a, b MainKeyFile) int { return strings.Compare(a.Path, b.Path) })
	return nil
}
