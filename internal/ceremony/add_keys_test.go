package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // an old binding is made with it, and it is refused
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/personalstate/severaltest"
)

// The tests of the addition of day-to-day keys that only a server shows. The names have AddKeys.

// adW is a bundle and what a server shows of its main keys A and B: each with one key to sign more than the own copy.
type adW struct {
	*crvW
	server map[string][]byte // the copy of the server, by label
	mine   map[string]string // the fingerprint of the key that only the server has
}

func adBundle(t *testing.T) *adW {
	t.Helper()
	w := &adW{crvW: crvBundle(t), server: map[string][]byte{}, mine: map[string]string{}}
	for _, label := range []string{"A", "B"} {
		had := len(adRead(t, w.b.Certificate(label)).Subkeys)
		w.b.AddSubkey(label, crvAt.Add(-24*time.Hour)) // in the memory of the bundle, and in no file of it
		w.server[label] = w.b.Certificate(label)
		w.mine[label] = adRead(t, w.server[label]).Subkeys[had].Fingerprint
	}
	return w
}

func adRead(t *testing.T, copied []byte) *openpgp.ServedKey {
	t.Helper()
	k, err := openpgp.ReadPublicCopy(copied)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// adBlock is the file of the found keys with the fingerprints, as a look at the servers saves it.
func adBlock(t *testing.T, copied []byte, fps ...string) []byte {
	t.Helper()
	block, err := openpgp.FoundSubkeysBlock([]*openpgp.ServedKey{adRead(t, copied)}, fps)
	if err != nil {
		t.Fatal(err)
	}
	return block
}

func (w *adW) add(t *testing.T, label string, end ...ceremony.EndKey) ceremony.NamedKeys {
	t.Helper()
	return ceremony.NamedKeys{Add: []string{w.mine[label]}, Found: adBlock(t, w.server[label], w.mine[label]), End: end}
}

func (w *adW) judgeNamed(t *testing.T, at time.Time, named ceremony.NamedKeys) (*ceremony.CardRevocation, error) {
	t.Helper()
	fsys, err := fsx.OpenFS(w.b.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return ceremony.JudgeNamedKeys(context.Background(), fsys, named, at)
}

func TestTheAddKeysJudgementFindsTheMainKeyThatBoundTheKey(t *testing.T) {
	w := adBundle(t)
	for _, label := range []string{"A", "B"} {
		c, err := w.judgeNamed(t, crvAt, w.add(t, label))
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if c.By.Label != label || c.UnderAdopted() != (label == "A") || len(c.Subkeys) != 0 {
			t.Errorf("%+v by %s", c.Subkeys, c.By.Label)
		}
		c, err = w.judgeNamed(t, crvAt, w.add(t, label, ekLost(w.mine[label])))
		if err != nil || !slices.Equal(crvNames(c), []string{w.mine[label]}) {
			t.Errorf("%s, added and ended: %v", label, err)
		}
	}
}

func TestTheAddKeysJudgementRefuses(t *testing.T) {
	w := adBundle(t)
	mine := w.mine["B"]
	good := adBlock(t, w.server["B"], mine)
	refused := func(what string, named ceremony.NamedKeys, reason, says string) {
		t.Helper()
		c, err := w.judgeNamed(t, crvAt, named)
		var r *ceremony.RefusedError
		if c != nil || !errors.As(err, &r) || !slices.Equal(r.Reasons, []string{reason}) || !strings.Contains(r.Msg, says) {
			t.Errorf("%s: want %s with %q: %v", what, reason, says, err)
		}
	}
	forged := bytes.Replace(w.server["B"], w.packets(t, w.server["B"], mine), adFlipped(w.packets(t, w.server["B"], mine)), 1)
	armoured, err := openpgp.ArmourPublicKey(forged)
	if err != nil {
		t.Fatal(err)
	}
	refused("a forged binding", ceremony.NamedKeys{Add: []string{mine}, Found: armoured}, ceremony.ReasonNoSuchKey, "good signature")
	refused("a key that the file has not", ceremony.NamedKeys{Add: []string{strings.Repeat("1", 40)}, Found: good}, ceremony.ReasonNoSuchKey, "nothing says that it is yours")
	refused("no fingerprint", ceremony.NamedKeys{Add: []string{"x\x1b"}, Found: good}, ceremony.ReasonNoSuchKey, `x\u001b`)
	other := adBundle(t)
	theirs := other.mine["B"]
	refused("the file of another person", ceremony.NamedKeys{Add: []string{theirs}, Found: adBlock(t, other.server["B"], theirs)}, ceremony.ReasonNoSuchKey, "one of your main keys")
	refused("no file", ceremony.NamedKeys{Add: []string{mine}}, ceremony.ReasonFoundFile, "--save")
	refused("a file that is none", ceremony.NamedKeys{Add: []string{mine}, Found: []byte("EVIL")}, ceremony.ReasonFoundFile, "cannot be read")
	refused("a file that is too long", ceremony.NamedKeys{Add: []string{mine}, Found: make([]byte, openpgp.MaxServedBytes+1)}, ceremony.ReasonFoundFile, "longer")
	refused("a key that is there", ceremony.NamedKeys{Add: []string{w.sign}, Found: adBlock(t, w.server["B"], w.sign)}, ceremony.ReasonKeyInYourCopy, "under the main key B")
	refused("a key that is there with other bytes", ceremony.NamedKeys{Add: []string{w.sign}, Found: adBlock(t, w.ended(t, "B", w.sign), w.sign)},
		ceremony.ReasonKeyInYourCopy, "never replaced")
	both := slices.Concat(good, adBlock(t, w.server["A"], w.mine["A"]))
	refused("keys of two main keys", ceremony.NamedKeys{Add: []string{mine, w.mine["A"]}, Found: both}, ceremony.ReasonTwoMainKeys, "B and A")
	refused("the end of a key of another main key", ceremony.NamedKeys{Add: []string{mine}, Found: good, End: []ceremony.EndKey{ekLost(w.old)}}, ceremony.ReasonTwoMainKeys, "B and A")
	ended := adBlock(t, w.ended(t, "B", mine), mine)
	refused("the end of a key that ended on the server", ceremony.NamedKeys{Add: []string{mine}, Found: ended, End: []ceremony.EndKey{ekLost(mine)}}, ceremony.ReasonAlreadyEnded, mine)
	if c, err := w.judgeNamed(t, crvAt, ceremony.NamedKeys{Add: []string{mine}, Found: ended}); err != nil || c == nil {
		t.Errorf("a key that ended on the server is added as ended: %v", err)
	}
	if _, err := w.judgeNamed(t, crvAt.Add(-25*time.Hour), w.add(t, "B")); err == nil || !strings.Contains(err.Error(), "check the clock") {
		t.Errorf("a binding of a later time than the clock: %v", err)
	}
	for says, named := range map[string]ceremony.NamedKeys{
		"none is named": {End: []ceremony.EndKey{ekLost(w.sign)}, Found: good},
		"1 to 64":       {Add: slices.Repeat([]string{mine}, files.MaxNamedKeys+1), Found: good},
	} {
		if _, err := w.judgeNamed(t, crvAt, named); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("want an error with %q: %v", says, err)
		}
	}
}

// A binding with SHA-1 is added only to be ended, and a certificate takes no more keys than its reader.
func TestTheAddKeysJudgementHoldsWeakBindingsAndTheSize(t *testing.T) {
	w := adBundle(t)
	weak, fp := adWeak(t, w.b, "B", crvAt.Add(-time.Hour))
	named := ceremony.NamedKeys{Add: []string{fp}, Found: adBlock(t, weak, fp)}
	_, err := w.judgeNamed(t, crvAt, named)
	crvRefused(t, err, ceremony.ReasonWeakBinding, "SHA-1")
	named.End = []ceremony.EndKey{ekUnused(fp)}
	if _, err = w.judgeNamed(t, crvAt, named); err != nil {
		t.Errorf("a weak key that the plan ends: %v", err)
	}

	for at := crvAt.Add(-time.Hour); len(adRead(t, w.b.Certificate("B")).Subkeys) < openpgp.MaxForeignSubkeys; at = at.Add(time.Second) {
		w.b.AddSubkey("B", at)
	}
	full := adRead(t, w.b.Certificate("B"))
	named.Add = []string{fp}
	for _, s := range full.Subkeys {
		if s.Fingerprint != w.sign && s.Fingerprint != w.auth && s.Fingerprint != w.other {
			named.Add = append(named.Add, s.Fingerprint)
		}
	}
	if named.Found, err = openpgp.FoundSubkeysBlock([]*openpgp.ServedKey{full, adRead(t, weak)}, named.Add); err != nil {
		t.Fatal(err)
	}
	_, err = w.judgeNamed(t, crvAt, named)
	crvRefused(t, err, ceremony.ReasonCertificateFull, "at most 64")
}

// packets are the packets of one subkey of a copy, as the reader writes them.
func (w *adW) packets(t *testing.T, copied []byte, fp string) []byte {
	t.Helper()
	f, ok := adRead(t, copied).Found(fp)
	if !ok {
		t.Fatalf("the copy has no key %s", fp)
	}
	return f.Packets
}

// ended is the copy of the server after the main key ended one key there.
func (w *adW) ended(t *testing.T, label, fp string) []byte {
	t.Helper()
	cert := w.server[label]
	held, err := openpgp.ParseHeldDigest(files.Digest(cert))
	if err != nil {
		t.Fatal(err)
	}
	k, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := openpgp.NewAdoptedIssuer(k, w.b.Signer(label))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := openpgp.PlanSubkeyRevocation(k, crvAt.Add(-time.Hour), fp, openpgp.Superseded)
	if err != nil {
		t.Fatal(err)
	}
	r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, issuer, plan)
	if err != nil {
		t.Fatal(err)
	}
	out, err := openpgp.MergeSubkeyRevocations(cert, r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func adFlipped(packets []byte) []byte {
	out := bytes.Clone(packets)
	out[len(out)-1] ^= 1
	return out
}

// adWeak is a copy of the main key with one subkey to log in with, whose binding is made with SHA-1.
func adWeak(t *testing.T, b *severaltest.Bundle, label string, at time.Time) (copied []byte, fp string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := openpgp.NewSubkey(&key.PublicKey, at)
	if err != nil {
		t.Fatal(err)
	}
	first := func(data []byte) *packet.OpaquePacket {
		p, err := packet.NewOpaqueReader(bytes.NewReader(data)).Next()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	main, subkey := first(b.Certificate(label)), first(sub.Packet())
	issuer, err := hex.DecodeString(b.Fingerprint(label))
	if err != nil {
		t.Fatal(err)
	}
	hashed := binary.BigEndian.AppendUint32([]byte{5, 2}, uint32(at.Unix()))
	// it may log in, and then the fingerprint of the main key
	hashed = append(hashed, 2, 27, 0x20)
	hashed = append(append(hashed, 22, 33, 4), issuer...)
	body := append(binary.BigEndian.AppendUint16([]byte{4, 0x18, 19, 2}, uint16(len(hashed))), hashed...)
	h := sha1.New() //nolint:gosec // as above
	for _, k := range [][]byte{main.Contents, subkey.Contents} {
		h.Write(append(binary.BigEndian.AppendUint16([]byte{0x99}, uint16(len(k))), k...))
	}
	h.Write(body)
	h.Write(binary.BigEndian.AppendUint32([]byte{4, 0xff}, uint32(len(body))))
	digest := h.Sum(nil)
	der, err := b.Signer(label).Sign(rand.Reader, digest, crypto.SHA1)
	if err != nil {
		t.Fatal(err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	body = append(append(body, 0, 0), digest[:2]...)
	for _, n := range []*big.Int{sig.R, sig.S} {
		body = append(binary.BigEndian.AppendUint16(body, uint16(n.BitLen())), n.Bytes()...)
	}
	var out bytes.Buffer
	for _, p := range []*packet.OpaquePacket{main, subkey, {Tag: 2, Contents: body}} {
		if err := p.Serialize(&out); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes(), sub.Fingerprint()
}

// runner is the bundle in the world of the runs, whose clock, disk and close it has.
func (w *adW) runner(t *testing.T) *cgW {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(qwDir(root), os.DirFS(w.b.Dir)); err != nil {
		t.Fatal(err)
	}
	c := cgAt(t, root)
	c.now = crvAt
	return c
}

// adRun changes the named keys as the one command does. Nobody is there who could give a PIN or a passphrase.
func adRun(c *cgW, named ceremony.NamedKeys) (*ceremony.Done, error) {
	c.t.Helper()
	return rvRun(c, "", func(in *ceremony.RunIn) { in.RevokeCard, in.Keys = ceremony.RevokeCardIn{}, named })
}

func TestAnAddKeysRunSignsNothingAndAddsTheBytesThatWereShown(t *testing.T) {
	w := adBundle(t)
	for _, label := range []string{"A", "B"} {
		c := w.runner(t)
		mine := w.mine[label]
		before := ekCerts(c)
		done, err := adRun(c, w.add(t, label))
		if err != nil {
			t.Fatalf("the run: %v\n%s", err, c.console)
		}
		c.clean("after a key was added")
		after := ekCerts(c)
		for l := range before {
			want := before[l]
			if l == label {
				want = slices.Concat(want, w.packets(t, w.server[label], mine))
			}
			if !bytes.Equal(after[l], want) {
				t.Errorf("%s was added to %s, and the certificate of %s is not what it was with the key at its end", mine, label, l)
			}
		}
		rec := c.record(done.Ceremony)
		changes, err := rec.Changes()
		if err != nil || !slices.Equal(changes, []files.AppliedChange{{Change: files.ChangeAddSubkey, Object: "openpgp/" + label}}) {
			t.Errorf("the record applied %v (%v)", changes, err)
		}
		born := label == "B"
		if len(rec.Signatures) != 0 || rec.LimitShown || (rec.Root.Store == files.StorePIV) != born || (done.Roots[0].Store == files.StorePIV) != born {
			t.Errorf("signatures %v, limit shown %v, root %+v, %+v", rec.Signatures, rec.LimitShown, rec.Root, done.Roots)
		}
		if lines := c.read("history/" + done.Ceremony + "/" + files.SignaturesFile); len(lines) != 0 {
			t.Errorf("the journal of signatures: %q", lines)
		}
		ekSays(c, "adds 1 day-to-day key to the public key of the main key "+label+": you say that you made it", "needs no new signature",
			"no key signs: no card and no key file is asked for", "do not confirm", mine+": added", "changed, by the added keys", "publish the changed certificate")
		ekSaysNot(c, "touch 1 of", "touch the", "key file, against", "Anyone who copies", "ended as")
		adGnuPG(t, after[label], mine)

		c.now = c.now.Add(time.Hour)
		_, err = adRun(c, w.add(t, label))
		cgRefused(t, "a second addition", err, ceremony.ReasonKeyInYourCopy)
	}
}

// adGnuPG has GnuPG read the certificate, with a home of its own, and finds the subkey in it.
func adGnuPG(t *testing.T, cert []byte, fps ...string) {
	t.Helper()
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not on PATH")
	}
	file := filepath.Join(t.TempDir(), "key.pgp")
	if err := os.WriteFile(file, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(gpg, "--homedir", t.TempDir(), "--batch", "--no-autostart", "--with-colons", "--import-options", "show-only", "--import", file).CombinedOutput()
	if err != nil {
		t.Fatalf("gpg: %v\n%s", err, out)
	}
	for _, fp := range fps {
		if !bytes.Contains(out, []byte(strings.ToUpper(fp))) {
			t.Errorf("gpg does not show the key %s:\n%s", fp, out)
		}
	}
}

// The root card ends a key that the same plan adds, and one yes is enough for both.
func TestAnAddKeysRunMayEndTheKeyThatItAdds(t *testing.T) {
	w := rkNew(t)
	keep := t.TempDir()
	if err := os.CopyFS(keep, os.DirFS(w.dir())); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.planRun(); err != nil {
		t.Fatalf("the binding: %v\n%s", err, w.console)
	}
	// the person goes back to an older copy of the bundle, and the server still has the two keys
	server := w.mainCerts()["B"]
	sign, auth := ekOne(w.cgW, "B", "sign"), ekOne(w.cgW, "B", "authenticate")
	adPutBack(t, w.dir(), keep)
	w.now = w.now.Add(time.Hour)
	w.asked, w.pinSends, w.rootSigns = nil, 0, 0
	w.console.Reset()
	before := w.mainCerts()

	named := ceremony.NamedKeys{Add: []string{auth, sign}, Found: adBlock(t, server, sign, auth), End: []ceremony.EndKey{ekLost(sign)}}
	folders := evFolders(t, w.cgW)
	done, err := rvRun(w.cgW, "", func(in *ceremony.RunIn) { w.inputs(in); in.RevokeCard, in.Keys = ceremony.RevokeCardIn{}, named })
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, w.console)
	}
	w.clean("after two keys were added and one was ended")
	after := w.mainCerts()
	if !bytes.Equal(before["A"], after["A"]) || !bytes.Equal(before["C"], after["C"]) {
		t.Error("another certificate than that of B changed")
	}
	if live := ekKeys(w.cgW, "B", "authenticate"); !slices.Equal(live, []string{auth}) || len(ekKeys(w.cgW, "B", "sign")) != 0 {
		t.Errorf("the live keys: %v", live)
	}
	if len(w.asked) != 1 || w.rootSigns != 1 {
		t.Errorf("asked %v, %d signatures", w.asked, w.rootSigns)
	}
	changes, err := w.record(done.Ceremony).Changes()
	words := []string{}
	for _, c := range changes {
		words = append(words, c.Change)
	}
	if err != nil || !slices.Equal(words, []string{files.ChangeAddSubkey, files.ChangeAddSubkey, files.ChangeRevokeSubkey}) {
		t.Errorf("the record applied %v (%v)", changes, err)
	}
	ekSays(w.cgW, "adds 2 day-to-day keys to the public key of the main key B", "ends 1 day-to-day key of the main key B", "touch 1 of 1",
		"by the added keys and the revocations")
	p := evNewPlan(t, w.cgW, folders)
	if !p.NamesKeys() || p.SignsNothing() || len(p.SubkeyChanges.Added) != 2 || len(p.Lines()) != 1 {
		t.Errorf("the plan: %+v", p.SubkeyChanges)
	}
	adGnuPG(t, after["B"], sign, auth)
}

func adPutBack(t *testing.T, dir, keep string) {
	t.Helper()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(dir, os.DirFS(keep)); err != nil {
		t.Fatal(err)
	}
}

// Every write of a run that signs nothing is cut once. Close settles what stands, and the next run adds the key.
func TestAnAddKeysRunThatStopsAtAnyWriteIsSettled(t *testing.T) {
	w := adBundle(t)
	named := w.add(t, "B")
	base := w.runner(t)
	if _, err := adRun(base, named); err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, o := range base.fsst.ops() {
		if desc, ok := strings.CutPrefix(o, "write "); ok {
			writes = append(writes, desc)
		}
	}
	if len(writes) < 20 {
		t.Fatalf("the run has %d changing calls: %v", len(writes), writes)
	}
	for at, desc := range writes {
		t.Run(fmt.Sprintf("%02d", at+1), func(t *testing.T) {
			c := w.runner(t)
			again := func() (*ceremony.Done, error) { return adRun(c, named) }
			c.fsst.kind, c.fsst.at, c.fsst.err = "write", at+1, errors.New("test: the write was cut")
			_, err := again()
			if c.fsst.fired == "" || err == nil {
				t.Fatalf("the cut at %s did not happen, or a failed write was taken for a good one: %v", desc, err)
			}
			for _, words := range []string{"key directory", "signs again", "--lost", "the key signed"} {
				if strings.Contains(err.Error(), words) && !strings.Contains(err.Error(), "signed nothing") {
					t.Errorf("a stop of a run that signs nothing says %q: %v", words, err)
				}
			}
			rvSettle(c, err, again)
			if !slices.Contains(ekKeys(c, "B", "sign"), w.mine["B"]) {
				t.Error("the key is not in the own copy")
			}
		})
	}
}

func TestAnAddKeysPlanIsNotRunFromItsFolder(t *testing.T) {
	w := adBundle(t)
	c := w.runner(t)
	done, err := adRun(c, w.add(t, "B"))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := ceremony.ReadSavedPlan(c.fs(), "history/"+done.Ceremony+"/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	_, err = rvRun(c, "", func(in *ceremony.RunIn) { in.RevokeCard, in.Plan, in.Saved = ceremony.RevokeCardIn{}, saved, true })
	if err == nil || !strings.Contains(err.Error(), "adds day-to-day keys is made and confirmed in one command, ritueel revoke --mine and --found") {
		t.Errorf("the plan run from its folder: %v", err)
	}
}

// Each fact of the plan that is rewritten, with the digests that name it, is found by the history.
func TestAnAddKeysRunThatWasRewrittenIsFoundByHistory(t *testing.T) {
	w := adBundle(t)
	c := w.runner(t)
	done, err := adRun(c, w.add(t, "B"))
	if err != nil {
		t.Fatal(err)
	}
	dir := "history/" + done.Ceremony + "/"
	orig := map[string]string{}
	for _, n := range []string{files.PlanFile, files.AttemptFile, files.RecordFile} {
		orig[n] = string(c.read(dir + n))
	}
	put := func(texts map[string]string) {
		for n, text := range texts {
			c.write(dir+n, text)
		}
	}
	p, err := files.ReadPlan([]byte(orig[files.PlanFile]))
	if err != nil {
		t.Fatal(err)
	}
	added := p.SubkeyChanges.Added[0]
	for _, x := range []struct{ what, file, old, new, says string }{
		{"the digest of the packets", files.PlanFile, added.PacketsSHA256, strings.Repeat("0", 64), "with the bytes that its plan adds"},
		{"the key", files.PlanFile, added.Fingerprint, w.sign, "with the bytes that its plan adds"},
		{"the certificate that was held", files.PlanFile, p.SubkeyChanges.CertificateSHA256, strings.Repeat("0", 64), ""},
		{"the word of the record", files.RecordFile, files.ChangeAddSubkey, files.ChangeRevokeSubkey, ""},
	} {
		texts := map[string]string{}
		for n, text := range orig {
			texts[n] = text
		}
		texts[x.file] = strings.ReplaceAll(orig[x.file], x.old, x.new)
		if texts[x.file] == orig[x.file] {
			t.Fatalf("%s: %s does not hold %s", x.what, x.file, x.old)
		}
		swap := func(in, of string) {
			texts[in] = strings.ReplaceAll(texts[in], files.Digest([]byte(orig[of])), files.Digest([]byte(texts[of])))
		}
		swap(files.AttemptFile, files.PlanFile)
		swap(files.RecordFile, files.PlanFile)
		swap(files.RecordFile, files.AttemptFile)
		put(texts)
		rep, err := history.Check(t.Context(), c.fs())
		found := ""
		if err == nil {
			for _, f := range rep.Findings {
				found += f.Detail + "\n"
			}
		}
		if err != nil || rep.Clean() || !strings.Contains(found, x.says) {
			t.Errorf("%s was rewritten, and history says %v %q, want %q", x.what, err, found, x.says)
		}
		put(orig)
	}
	c.clean("after the files are back")
}

// A history that version 0.2.0 wrote has its revocations in records of version 1, with no plan that names the keys. It is
// read as before, and a key is added after it.
func TestAnAddKeysRunFollowsAnOlderHistory(t *testing.T) {
	w := adBundle(t)
	// the older history has none of the new members, and the server has the key that it lacks
	old := crvBundle(t)
	old.b.Revoke("B", crvAt.Add(-48*time.Hour+4*time.Hour), old.sign)
	w.crvW = old
	old.b.AddSubkey("B", crvAt.Add(-time.Hour))
	w.server["B"] = old.b.Certificate("B")
	subkeys := adRead(t, w.server["B"]).Subkeys
	w.mine["B"] = subkeys[len(subkeys)-1].Fingerprint
	c := w.runner(t)
	rep := c.clean("the older history")
	if text := c.read("history/" + adNewest(t, c) + "/record.json"); !bytes.Contains(text, []byte(`"version":1`)) {
		t.Errorf("the older record is not of version 1: %s", text)
	}
	done, err := adRun(c, w.add(t, "B"))
	if err != nil {
		t.Fatalf("the run: %v\n%s", err, c.console)
	}
	if now := c.clean("after the addition"); now.Records != rep.Records+1 {
		t.Errorf("%d records after %d", now.Records, rep.Records)
	}
	if rec := c.record(done.Ceremony); rec.Version != files.ExtendedVersion {
		t.Errorf("the new record has the version %d", rec.Version)
	}
}

func adNewest(t *testing.T, c *cgW) string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(c.dir(), "history"))
	if err != nil || len(ents) == 0 {
		t.Fatalf("the history: %v", err)
	}
	return ents[len(ents)-1].Name()
}
