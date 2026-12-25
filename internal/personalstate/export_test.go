package personalstate

import "ritueel.id/ritueel/internal/ceremony/files"

// SetAdoptionRequests puts requests in the record of the adoption that the facts hold. A record on the disk with such requests fails the history
// check before the state is read, so this is the one way to the check of the state itself.
func SetAdoptionRequests(f *Facts, requests []files.RecordRequest) error {
	rec, _, err := f.adoptionRecord()
	if err != nil {
		return err
	}
	rec.Requests = requests
	return nil
}
