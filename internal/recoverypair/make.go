package recoverypair

// SoftwareStep is the step of [MakeSoftwareFile] that failed.
type SoftwareStep int

// The steps of [MakeSoftwareFile], in order.
const (
	SoftwareMake SoftwareStep = iota + 1
	SoftwareTest
	SoftwareSeal
	SoftwareRecord
)

// SoftwareFile is a new pair in software as the two files hold it: no private half is in the clear.
type SoftwareFile struct {
	Public Pair
	// Record is the public halves as a file keeps them, and Sealed the closed file.
	Record, Sealed []byte
}

// MakeSoftwareFile makes a new pair, lets it open its own test file, closes it with the passphrase and wipes both
// private halves. With an error it gives the step that failed.
func MakeSoftwareFile(pass []byte) (*SoftwareFile, SoftwareStep, error) {
	pair, err := NewSoftware()
	if err != nil {
		return nil, SoftwareMake, err
	}
	defer pair.Wipe()
	if err := pair.Test(); err != nil {
		return nil, SoftwareTest, err
	}
	sealed, err := pair.Seal(pass)
	if err != nil {
		return nil, SoftwareSeal, err
	}
	public := pair.Pair()
	record, err := public.Record()
	if err != nil {
		return nil, SoftwareRecord, err
	}
	return &SoftwareFile{Public: public, Record: record, Sealed: sealed}, 0, nil
}
