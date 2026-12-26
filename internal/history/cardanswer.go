package history

import "ritueel.id/ritueel/internal/ceremony/files"

// completedCardAnswer says what is wrong with a completed answer to a request for card secrets, or "". Its record lists no artifact, so only its
// plan is held to it. An error is a read that failed.
func (ck *checker) completedCardAnswer(folder string, rec *files.Record) (string, error) {
	a := rec.CardSecretsAnswer
	p, why, err := ck.planOfRecord(folder, rec)
	if p == nil || why != "" || err != nil {
		return why, err // a plan that is not the listed one has the finding of the listed plan
	}
	if q := p.CardSecretsAnswer; p.Ceremony != folder || q == nil || q.Card != a.Card || q.Serial != a.Serial || q.Request.SHA256 != a.RequestSHA256 {
		return "its plan is not the plan of this answer to a request for card secrets", nil
	}
	return "", nil
}
