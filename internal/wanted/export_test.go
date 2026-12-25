package wanted

import "testing"

// ReadCardBornKeys sets the switch of the keys that are born on root cards for one test.
func ReadCardBornKeys(t testing.TB, on bool) {
	t.Helper()
	was := readCardBornKeys
	readCardBornKeys = on
	t.Cleanup(func() { readCardBornKeys = was })
}
