package browser

// Refusal is the reason why this computer gets no window. Its text is one sentence that names the other way.
type Refusal struct {
	// Why is the reason, with no capital letter at its start and no full stop at its end.
	Why string
}

func (r *Refusal) Error() string {
	return "the window does not start, because " + r.Why + "; the command line does the same work without a window: ritueel --help"
}
