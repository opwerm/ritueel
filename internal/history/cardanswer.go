package history

import "ritueel.id/ritueel/internal/ceremony/files"

// cardSealed is a sealed file that a completed set-up or adoption lists for the card of a name and a serial.
type cardSealed struct {
	card, serial string
	file         files.FileRef
}

// cardAnswerNote is a completed answer: its ceremony folder, and the sealed file that its plan opens, with the card of its record.
type cardAnswerNote struct {
	folder string
	source cardSealed
}

// noteCardSealed keeps the sealed file of a completed set-up or adoption that is sound.
func (ck *checker) noteCardSealed(card, serial string, file files.FileRef) {
	if ck.cardSealed == nil {
		ck.cardSealed = map[cardSealed]bool{}
	}
	ck.cardSealed[cardSealed{card, serial, file}] = true
}

// cardAnswers holds each completed answer to the cards of the history, when every record was read: it names a card that a completed set-up or
// adoption knows, and opens a sealed file that one of them lists for that card.
func (ck *checker) cardAnswers() {
	for _, a := range ck.answers {
		if ck.cardSealed[a.source] {
			continue
		}
		why := "it names a card that no completed set-up or adoption of this history knows"
		for s := range ck.cardSealed {
			if s.card == a.source.card && s.serial == a.source.serial {
				why = "its plan opens a sealed file that this history does not list for its card"
				break
			}
		}
		ck.col.add(RecordInvalid, "history/"+a.folder+"/"+files.RecordFile, why)
	}
}

// completedCardAnswer says what is wrong with a completed answer to a request for card secrets, or "". Its record lists no artifact, so its plan
// is held to it, and [checker.cardAnswers] judges its card later. An error is a read that failed.
func (ck *checker) completedCardAnswer(folder string, rec *files.Record) (string, error) {
	a := rec.CardSecretsAnswer
	p, why, err := ck.planOfRecord(folder, rec)
	if p == nil || why != "" || err != nil {
		return why, err // a plan that is not the listed one has the finding of the listed plan
	}
	if q := p.CardSecretsAnswer; p.Ceremony != folder || q == nil || q.Card != a.Card || q.Serial != a.Serial || q.Request.SHA256 != a.RequestSHA256 {
		return "its plan is not the plan of this answer to a request for card secrets", nil
	}
	ck.answers = append(ck.answers, cardAnswerNote{folder, cardSealed{a.Card, a.Serial, p.CardSecretsAnswer.Source}})
	return "", nil
}
