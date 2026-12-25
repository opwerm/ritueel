//go:build linux || darwin

package history

import (
	"fmt"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

var encPrimary = strings.Repeat("a", 40)

// backupBytes are the bytes of the backup number n, and backupRefOf the file that a record lists for it.
func backupBytes(n int) []byte { return []byte(fmt.Sprintf("backup %d\n", n)) }

func backupRefOf(n int) files.FileRef {
	d := files.Digest(backupBytes(n))
	return files.FileRef{Path: files.EncryptionKeyPath(strings.Repeat(fmt.Sprintf("%x", n%16), 40), d), SHA256: d}
}

func backupPath(n int) string { return backupRefOf(n).Path }

// makeKey makes a ceremony the make of an encryption key that writes the backup number n. finishes is the
// number of the backup it finishes, 0 for none. edit changes the ceremony after it. A make follows a ceremony
// with a trust set, so it is not the first of a bundle.
func makeKey(n, finishes int, edit ...func(*rec)) func(*rec) {
	return func(r *rec) {
		change := []any{map[string]any{"change": "make-encryption-key", "object": "openpgp/encryption"}}
		r.artifacts[backupPath(n)] = backupBytes(n)
		r.plan.Applies = change
		r.plan.Root = &files.PlanRoot{Label: "A", OpenPGP: encPrimary}
		r.plan.EncryptionKey = &files.EncryptionKey{
			Label: "A", Fingerprint: encPrimary, CertificateSHA256: digestA, Generation: 1,
			Algorithm: files.EncryptionAlgorithm, KDF: files.EncryptionKDF,
			Created: "2026-11-14T10:00:00Z", Ends: "2027-12-14T10:00:00Z", Writes: []string{"trust/a.asc"},
		}
		r.plan.Signatures = []any{map[string]any{"n": 1, "kind": "subkey-binding", "derived": true}}
		if finishes != 0 {
			ref := backupRefOf(finishes)
			r.plan.EncryptionKey.Finishes = &ref
		}
		r.plan.BaseSequence = int64(r.n - 1)
		r.plan.TrustSequence = ptr(int64(r.n))
		r.attempt.Root = "A"
		if r.kind == "apply" {
			r.record.Root = &files.PlanRoot{Label: "A", OpenPGP: encPrimary}
		}
		r.record.Applied = change
		r.refresh()
		for _, e := range edit {
			e(r)
		}
	}
}

// loadKeyOn makes a ceremony the load of the backup number n on card.
func loadKeyOn(card string, n int, edit ...func(*rec)) func(*rec) {
	return func(r *rec) {
		change := []any{map[string]any{"change": "load-encryption-key", "object": "cards/" + card}}
		ref := backupRefOf(n)
		fingerprint, _, _ := files.ParseEncryptionKeyPath(ref.Path)
		r.artifacts = map[string][]byte{}
		r.plan.TrustSequence = nil
		r.plan.Applies = change
		r.plan.CardLoad = &files.CardLoad{Card: card, Serial: "123", Generation: 1, Touch: "on",
			Key: files.LoadKey{Fingerprint: fingerprint, Generation: 1, Sealed: ref}}
		r.record.TrustSequence = 0
		r.record.Applied = change
		r.refresh()
		for _, e := range edit {
			e(r)
		}
	}
}

// listingBackups makes a closing record list the backups.
func listingBackups(n ...int) func(*rec) {
	return func(r *rec) {
		r.artifacts = map[string][]byte{}
		for _, i := range n {
			r.artifacts[backupPath(i)] = backupBytes(i)
		}
		r.refresh()
	}
}

// noBackup leaves the backup number n unwritten.
func noBackup(n int) func(*rec) {
	return func(r *rec) {
		delete(r.artifacts, backupPath(n))
		r.refresh()
	}
}

func setFolder(r *rec) string { return "trust/" + r.set }

func TestAMakeALoadAndTheirStopsAreClean(t *testing.T) {
	cases := map[string]func(b *bundle) []wf{
		"a completed make": func(b *bundle) []wf { b.apply(makeKey(1, 0)); return nil },
		"a completed load": func(b *bundle) []wf {
			b.apply(makeKey(1, 0))
			b.apply(loadKeyOn("daily", 1))
			return nil
		},
		"a make stopped with no backup": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 0, noBackup(1)))
			return []wf{{UnfinishedCeremony, setFolder(r)}}
		},
		"a make stopped with the backup written": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 0))
			return []wf{{UnfinishedCeremony, setFolder(r)}, {UnfinishedCeremony, backupPath(1)}}
		},
		"a closed make, finished by a later run": func(b *bundle) []wf {
			s := b.unfinished(makeKey(1, 0, noSet, func(r *rec) { r.artifacts[backupPath(1)] = backupBytes(1) }))
			b.closing(s, listingBackups(1))
			b.apply(makeKey(1, 1))
			return nil
		},
		"a load that stopped": func(b *bundle) []wf {
			b.apply(makeKey(1, 0))
			s := b.unfinished(loadKeyOn("daily", 1))
			b.closing(s, func(r *rec) { r.artifacts = map[string][]byte{}; r.refresh() })
			return nil
		},
		"a load that is open": func(b *bundle) []wf {
			b.apply(makeKey(1, 0))
			b.unfinished(loadKeyOn("daily", 1))
			return nil
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			b.apply()
			want := build(b)
			wantFindings(t, b.run(), want)
		})
	}
}

func TestAMakeOrALoadThatIsNotWholeFails(t *testing.T) {
	// invalid builds a bundle and names the record that has the finding.
	invalid := func(name string, build func(b *bundle) *rec) {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			b.apply()
			r := build(b)
			has(t, b.run(), RecordInvalid, recordFile(r))
		})
	}
	apply := func(opts ...func(*rec)) func(b *bundle) *rec {
		return func(b *bundle) *rec { return b.apply(opts...) }
	}
	list := func(path string, data []byte) func(*rec) {
		return func(r *rec) {
			r.artifacts[path] = data
			r.refresh()
		}
	}
	invalid("a make with no backup", apply(makeKey(1, 0, noBackup(1))))
	invalid("a make with two backups", apply(makeKey(1, 0, list(backupPath(2), backupBytes(2)))))
	invalid("a backup whose name does not fit", apply(makeKey(1, 0, noBackup(1),
		list("sealed/encryption/"+strings.Repeat("1", 40)+"-00000000.age", backupBytes(1)))))
	invalid("a make whose plan is of another ceremony kind", apply(makeKey(1, 0, func(r *rec) {
		r.plan.EncryptionKey, r.plan.Root, r.plan.BaseSequence = nil, nil, 0
		r.plan.Applies = []any{}
		r.refresh()
	})))
	invalid("a make whose plan finishes another backup", apply(makeKey(1, 0, func(r *rec) {
		ref := backupRefOf(2)
		r.plan.EncryptionKey.Finishes = &ref
		r.refresh()
	})))
	invalid("a record of another kind lists a backup", apply(list(backupPath(1), backupBytes(1))))
	invalid("a load that lists a backup", apply(loadKeyOn("daily", 1, list(backupPath(1), backupBytes(1)))))
	invalid("a load whose plan is of another card", apply(loadKeyOn("daily", 1, func(r *rec) {
		r.plan.CardLoad.Card = "spare"
		r.plan.Applies = []any{map[string]any{"change": "load-encryption-key", "object": "cards/spare"}}
		r.refresh()
	})))
	invalid("a closed load lists a trust file", func(b *bundle) *rec {
		s := b.unfinished(loadKeyOn("daily", 1))
		return b.closing(s, list("trust/9-00000000/keys.txt", []byte("x")))
	})
	namesRoot := func(r *rec) {
		r.attempt.Root = "A"
		r.attemptBytes = must(r.attempt.Canonical())
	}
	nothing := func(r *rec) {
		r.artifacts = map[string][]byte{}
		r.refresh()
	}
	invalid("a closed load whose attempt names a root", func(b *bundle) *rec {
		s := b.unfinished(loadKeyOn("daily", 1, namesRoot))
		return b.closing(s, nothing)
	})
	invalid("a closed load whose attempt names a root lists a trust file", func(b *bundle) *rec {
		s := b.unfinished(loadKeyOn("daily", 1, namesRoot))
		return b.closing(s, list("trust/9-00000000/keys.txt", []byte("x")))
	})
	invalid("a closed load lists a backup", func(b *bundle) *rec {
		s := b.unfinished(loadKeyOn("daily", 1))
		return b.closing(s, listingBackups(1))
	})
	invalid("a closed ceremony of another kind lists a backup", func(b *bundle) *rec {
		s := b.unfinished(noSet)
		return b.closing(s, listingBackups(1))
	})
	invalid("a closed make lists two backups", func(b *bundle) *rec {
		s := b.unfinished(makeKey(1, 0, noBackup(1)))
		return b.closing(s, listingBackups(1, 2))
	})
	invalid("a closed finishing make lists another backup", func(b *bundle) *rec {
		s := b.unfinished(makeKey(1, 1, noBackup(1)))
		return b.closing(s, listingBackups(2))
	})
	invalid("a closed make whose attempt names no root", func(b *bundle) *rec {
		s := b.unfinished(makeKey(1, 0, func(r *rec) {
			r.attempt.Root = ""
			r.attemptBytes = must(r.attempt.Canonical())
		}))
		return b.closing(s, listingBackups(1))
	})
	t.Run("the backup is gone", func(t *testing.T) {
		b := newBundle(t)
		b.apply()
		b.apply(makeKey(1, 0))
		b.remove(backupPath(1))
		wantFindings(t, b.run(), []wf{{FileMissing, backupPath(1)}})
	})
}

func TestBackupsThatNoRecordLists(t *testing.T) {
	stray := "sealed/encryption/" + strings.Repeat("1", 40) + "-00000000.age"
	cases := map[string]func(b *bundle) []wf{
		"a file": func(b *bundle) []wf {
			b.put(stray, []byte("x"))
			return []wf{{SealedUnlisted, stray}}
		},
		"a file beside the sealed files of the cards": func(b *bundle) []wf {
			b.apply(setUp("daily", 1, 0))
			b.put(backupPath(1), backupBytes(1))
			return []wf{{SealedUnlisted, backupPath(1)}}
		},
		"sealed/encryption is a file": func(b *bundle) []wf {
			b.put("sealed/encryption", []byte("x"))
			return []wf{{SealedUnlisted, "sealed/encryption"}}
		},
		"a folder that differs in letter case": func(b *bundle) []wf {
			b.put("sealed/Encryption/x", []byte("x"))
			return []wf{{SealedUnlisted, "sealed/Encryption"}}
		},
		"an open load writes none": func(b *bundle) []wf {
			b.unfinished(loadKeyOn("daily", 1))
			b.put(backupPath(1), backupBytes(1))
			return []wf{{SealedUnlisted, backupPath(1)}}
		},
		"an open make whose attempt names no root": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 0, func(r *rec) { r.attempt.Root = "" }))
			return []wf{{UnfinishedCeremony, setFolder(r)}, {SealedUnlisted, backupPath(1)}}
		},
		"an open make whose attempt names another root": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 0, func(r *rec) { r.attempt.Root = "B" }))
			return []wf{{UnfinishedCeremony, setFolder(r)}, {SealedUnlisted, backupPath(1)}}
		},
		"an open make that finishes a backup writes none": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 1))
			return []wf{{UnfinishedCeremony, setFolder(r)}, {SealedUnlisted, backupPath(1)}}
		},
		"an open make, and a name that does not fit": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 0, noBackup(1)))
			b.put(stray, []byte("x"))
			return []wf{{UnfinishedCeremony, setFolder(r)}, {SealedUnlisted, stray}}
		},
		"two backups that one open make could have written": func(b *bundle) []wf {
			r := b.unfinished(makeKey(1, 0))
			b.put(backupPath(2), backupBytes(2))
			return []wf{{UnfinishedCeremony, setFolder(r)}, {SealedUnlisted, backupPath(1)}, {SealedUnlisted, backupPath(2)}}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			b.apply()
			want := build(b)
			wantFindings(t, b.run(), want, UnexpectedFile)
		})
	}
}
