package history

import (
	"errors"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

func TestTheRequestsThatARunKeepsAreBounded(t *testing.T) {
	ck := &checker{rd: &reader{fileReads: 2}, recs: []recInfo{{}}}
	rec := &files.Record{Requests: []files.RecordRequest{{Stem: "a"}, {Stem: "b"}}}
	if err := ck.noteRequests(rec); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if err := ck.noteRequests(rec); !errors.Is(err, ErrTooMuch) {
		t.Errorf("over the limit: %v", err)
	}
}
