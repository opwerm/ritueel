//go:build linux || darwin

package history

import (
	"errors"
	"fmt"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// sealedBytes are the bytes of a sealed file of the tests, and sealedPath its path.
func sealedBytes(card string, n int) []byte { return []byte(fmt.Sprintf("sealed %s %d\n", card, n)) }

func sealedPath(card string, n int) string {
	return files.SealedCardPath(card, files.Digest(sealedBytes(card, n)))
}

// setUp makes a ceremony the set-up of card that seals the file number n. finishes is the number of
// the file it finishes, 0 for none. edit changes the ceremony after it.
func setUp(card string, n, finishes int, edit ...func(*rec)) func(*rec) {
	return func(r *rec) {
		path := sealedPath(card, n)
		ref := files.FileRef{Path: path, SHA256: files.Digest(sealedBytes(card, n))}
		change := []any{map[string]any{"change": "set-card-secret", "object": "cards/" + card}}
		r.artifacts = map[string][]byte{path: sealedBytes(card, n)}
		r.plan.TrustSequence = nil
		r.plan.Applies = change
		r.plan.CardSetup = &files.CardSetup{Card: card, Serial: "123", Generation: 1, Secrets: []string{files.SecretOpenPGPAdminPIN}}
		if finishes != 0 {
			r.plan.CardSetup.Finishes = &ref
		}
		r.record.TrustSequence = 0
		r.record.Applied = change
		r.refresh()
		for _, e := range edit {
			e(r)
		}
	}
}

// listing makes a closing record list the sealed file number n of the card.
func listing(card string, n int) func(*rec) {
	return func(r *rec) {
		r.artifacts = map[string][]byte{sealedPath(card, n): sealedBytes(card, n)}
		r.refresh()
	}
}

func recordFile(r *rec) string { return "history/" + r.folder + "/record.json" }

func TestASetUpAndItsStopsAreClean(t *testing.T) {
	cases := map[string]struct {
		build    func(b *bundle)
		notices  int
		findings []wf
	}{
		"a completed set-up":                        {build: func(b *bundle) { b.apply(setUp("daily", 1, 0)) }},
		"a set-up after ceremonies of another kind": {build: func(b *bundle) { b.apply(); b.apply(setUp("daily", 1, 0)); b.apply() }},
		"two cards": {build: func(b *bundle) { b.apply(setUp("daily", 1, 0)); b.apply(setUp("spare", 1, 0)) }},
		"stopped before the attempt": {build: func(b *bundle) {
			b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts, r.noAttempt = nil, true }))
		}},
		"an attempt and no file": {build: func(b *bundle) {
			b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts = nil }))
		}},
		"an attempt and a temporary name": {
			build: func(b *bundle) {
				b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts = nil }))
				b.put("sealed/cards/.rt-abc", []byte("x"))
			},
			findings: []wf{{UnexpectedFile, "sealed/cards/.rt-abc"}},
		},
		"stopped with the file written": {
			build:    func(b *bundle) { b.apply(); b.unfinished(setUp("daily", 1, 0)) },
			findings: []wf{{UnfinishedCeremony, sealedPath("daily", 1)}},
		},
		"closed with no file": {build: func(b *bundle) {
			s := b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts = nil }))
			b.closing(s)
		}},
		"closed with the file": {build: func(b *bundle) {
			s := b.unfinished(setUp("daily", 1, 0))
			b.closing(s, listing("daily", 1))
		}},
		"finished by a later run": {build: func(b *bundle) {
			s := b.unfinished(setUp("daily", 1, 0))
			b.closing(s, listing("daily", 1))
			b.apply(setUp("daily", 1, 1))
		}},
		"a finishing run that stopped": {build: func(b *bundle) {
			s := b.unfinished(setUp("daily", 1, 0))
			b.closing(s, listing("daily", 1))
			f := b.unfinished(setUp("daily", 1, 1))
			b.closing(f, listing("daily", 1))
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			c.build(b)
			wantFindings(t, b.run(), c.findings)
		})
	}
}

func TestASetUpThatIsNotWholeFails(t *testing.T) {
	bad := func(t *testing.T, build func(b *bundle) []wf) {
		t.Helper()
		b := newBundle(t)
		want := build(b)
		wantFindings(t, b.run(), want)
	}
	record := func(edit func(*rec)) func(b *bundle) []wf {
		return func(b *bundle) []wf {
			r := b.apply(setUp("daily", 1, 0, edit))
			return []wf{{RecordInvalid, recordFile(r)}}
		}
	}
	list := func(r *rec, path string, data []byte) {
		r.artifacts[path] = data
		r.refresh()
	}
	t.Run("two artifacts", func(t *testing.T) {
		bad(t, record(func(r *rec) { list(r, "other.txt", []byte("x")) }))
	})
	t.Run("no artifact", func(t *testing.T) {
		bad(t, record(func(r *rec) { r.artifacts = map[string][]byte{}; r.refresh() }))
	})
	t.Run("the name of another card", func(t *testing.T) {
		bad(t, record(func(r *rec) {
			r.artifacts = map[string][]byte{sealedPath("spare", 1): sealedBytes("spare", 1)}
			r.refresh()
		}))
	})
	t.Run("a name that does not fit the digest", func(t *testing.T) {
		bad(t, record(func(r *rec) {
			r.artifacts = map[string][]byte{"sealed/cards/daily-00000000.age": sealedBytes("daily", 1)}
			r.refresh()
		}))
	})
	t.Run("a plan of another card", func(t *testing.T) {
		bad(t, record(func(r *rec) {
			r.plan.CardSetup = &files.CardSetup{Card: "spare", Serial: "123", Generation: 1, Secrets: []string{files.SecretOpenPGPAdminPIN}}
			r.plan.Applies = []any{map[string]any{"change": "set-card-secret", "object": "cards/spare"}}
			r.refresh()
		}))
	})
	t.Run("a plan that finishes another file", func(t *testing.T) {
		bad(t, record(func(r *rec) {
			d := files.Digest(sealedBytes("daily", 2))
			r.plan.CardSetup.Finishes = &files.FileRef{Path: files.SealedCardPath("daily", d), SHA256: d}
			r.refresh()
		}))
	})
	t.Run("a record of another kind lists a sealed file", func(t *testing.T) {
		bad(t, func(b *bundle) []wf {
			r := b.apply(noSet, func(r *rec) { list(r, sealedPath("daily", 1), sealedBytes("daily", 1)) })
			return []wf{{RecordInvalid, recordFile(r)}}
		})
	})
	t.Run("a closing record of another kind of ceremony lists a sealed file", func(t *testing.T) {
		bad(t, func(b *bundle) []wf {
			s := b.unfinished(noSet)
			c := b.closing(s, listing("daily", 1))
			return []wf{{RecordInvalid, recordFile(c)}}
		})
	})
	t.Run("a closing record lists the file of another card", func(t *testing.T) {
		bad(t, func(b *bundle) []wf {
			s := b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts = nil }))
			c := b.closing(s, listing("spare", 1))
			return []wf{{RecordInvalid, recordFile(c)}}
		})
	})
	t.Run("a closed finishing run lists another file", func(t *testing.T) {
		bad(t, func(b *bundle) []wf {
			s := b.unfinished(setUp("daily", 1, 1, func(r *rec) { r.artifacts = nil }))
			c := b.closing(s, listing("daily", 2))
			return []wf{{RecordInvalid, recordFile(c)}}
		})
	})
	t.Run("the file is gone", func(t *testing.T) {
		bad(t, func(b *bundle) []wf {
			b.apply(setUp("daily", 1, 0))
			b.remove(sealedPath("daily", 1))
			return []wf{{FileMissing, sealedPath("daily", 1)}}
		})
	})
}

func TestSealedFilesThatNoRecordLists(t *testing.T) {
	const stray = "sealed/cards/daily-00000000.age"
	cases := map[string]func(b *bundle) []wf{
		"a file": func(b *bundle) []wf {
			b.put(stray, []byte("x"))
			return []wf{{SealedUnlisted, stray}}
		},
		"a folder, which is not entered": func(b *bundle) []wf {
			b.put("sealed/cards/deep/x.age", []byte("x"))
			return []wf{{SealedUnlisted, "sealed/cards/deep"}}
		},
		"a link": func(b *bundle) []wf {
			b.symlink("../../ritueel.yaml", stray)
			return []wf{{SealedUnlisted, stray}}
		},
		"a FIFO": func(b *bundle) []wf {
			b.fifo(stray)
			return []wf{{SealedUnlisted, stray}}
		},
		"a bad name": func(b *bundle) []wf {
			b.put("sealed/cards/a b", []byte("x"))
			return []wf{{UnexpectedName, `sealed/cards/a\x20b`}}
		},
		"sealed is a file": func(b *bundle) []wf {
			b.put("sealed", []byte("x"))
			return []wf{{SealedUnlisted, "sealed"}}
		},
		"sealed/cards is a link": func(b *bundle) []wf {
			b.mkdir("elsewhere")
			b.symlink("../elsewhere", "sealed/cards")
			return []wf{{SealedUnlisted, "sealed/cards"}}
		},
		"an open set-up of another card": func(b *bundle) []wf {
			b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts = nil }))
			b.put(sealedPath("spare", 1), sealedBytes("spare", 1))
			return []wf{{SealedUnlisted, sealedPath("spare", 1)}}
		},
		"an open set-up, and a name that does not fit": func(b *bundle) []wf {
			b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.artifacts = nil }))
			b.put(stray, []byte("x"))
			return []wf{{SealedUnlisted, stray}}
		},
		"an open set-up that finishes a file writes none": func(b *bundle) []wf {
			b.unfinished(setUp("daily", 1, 1))
			return []wf{{SealedUnlisted, sealedPath("daily", 1)}}
		},
		"an open attempt of a set-up that names a root": func(b *bundle) []wf {
			b.unfinished(setUp("daily", 1, 0, func(r *rec) {
				r.attempt.Root = "root-a"
				r.attemptBytes = must(r.attempt.Canonical())
			}))
			return []wf{{SealedUnlisted, sealedPath("daily", 1)}}
		},
		"an attempt that was planned on another end": func(b *bundle) []wf {
			b.apply(noSet)
			b.unfinished(setUp("daily", 1, 0, func(r *rec) { r.plan.LastRecordSHA256 = digestA; r.refresh() }))
			return []wf{{SealedUnlisted, sealedPath("daily", 1)}}
		},
		"a folder that differs from sealed in letter case": func(b *bundle) []wf {
			b.put("Sealed/cards/daily-00000000.age", []byte("x"))
			return []wf{{SealedUnlisted, "Sealed"}}
		},
		"a folder that differs from sealed/cards in letter case, beside it": func(b *bundle) []wf {
			b.apply(setUp("daily", 1, 0))
			b.put("sealed/CARDS/x", []byte("x"))
			return []wf{{SealedUnlisted, "sealed/CARDS"}}
		},
		"two files that one open set-up could have written": func(b *bundle) []wf {
			b.unfinished(setUp("daily", 1, 0))
			b.put(sealedPath("daily", 2), sealedBytes("daily", 2))
			return []wf{{SealedUnlisted, sealedPath("daily", 1)}, {SealedUnlisted, sealedPath("daily", 2)}}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			b := newBundle(t)
			want := build(b)
			wantFindings(t, b.run(), want, UnexpectedFile)
		})
	}
}

// The closing record of a set-up lists no file of a trust set; a closed set-up whose attempt names a root
// and a completed set-up whose plan names another ceremony are refused.
func TestTheRecordsOfASetUpAreHeldToItsPlanAndItsAttempt(t *testing.T) {
	t.Run("a closing record lists a trust file", func(t *testing.T) {
		b := newBundle(t)
		s := b.unfinished(setUp("daily", 1, 0))
		c := b.closing(s, listing("daily", 1), func(r *rec) {
			r.artifacts["trust/"+r.set+"/keys.txt"] = []byte("keys\n")
			r.refresh()
		})
		has(t, b.run(), RecordInvalid, recordFile(c))
	})
	t.Run("a closed set-up whose attempt names a root", func(t *testing.T) {
		b := newBundle(t)
		s := b.unfinished(setUp("daily", 1, 0, func(r *rec) {
			r.attempt.Root = "root-a"
			r.attemptBytes = must(r.attempt.Canonical())
		}))
		c := b.closing(s, listing("daily", 1))
		has(t, b.run(), RecordInvalid, recordFile(c))
	})
	t.Run("a plan of another ceremony", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(setUp("daily", 1, 0, func(r *rec) {
			r.plan.Ceremony = "20260101T000000Z-apply"
			r.record.PlanSHA256 = files.Digest(must(r.plan.Canonical()))
		}))
		wantFindings(t, b.run(), []wf{{RecordInvalid, recordFile(r)}})
	})
	// The attempt that a completed record names is held to its digest, as that of every completed apply is.
	t.Run("the attempt of a completed set-up is changed", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(setUp("daily", 1, 0, func(r *rec) { r.record.AttemptSHA256 = files.Digest(r.attemptBytes) }))
		wantFindings(t, b.run(), nil)
		b.put("history/"+r.folder+"/attempt.json", []byte("{}"))
		wantFindings(t, b.run(), []wf{{FileDigest, "history/" + r.folder + "/attempt.json"}})
	})
}

// The walk of sealed/cards/ counts against the limit of names of a run.
func TestTheSealedFilesCountAsNames(t *testing.T) {
	b := newBundle(t)
	for i := range 20 {
		b.put(fmt.Sprintf("sealed/cards/x-%08d.age", i), []byte("x"))
	}
	lim := limits{readBytes: MaxReadBytes, fileReads: MaxFileReads, perCode: MaxFindingsPerCode, walkEntries: 10}
	root, err := fsx.OpenFS(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if _, err := runFS(t, root, &lim); !errors.Is(err, ErrTooMuch) {
		t.Error("a walk of 20 names with a limit of 10 is done")
	}
}
