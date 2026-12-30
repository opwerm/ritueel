package prompt

import "context"

// Ask writes a question and reads one line with the echo off, as bytes that the caller clears. It judges nothing: the
// caller holds the line to its own rules. The errors are those of the other questions of a [Source].
func (s *Source) Ask(ctx context.Context, question string) ([]byte, error) {
	return s.ask(ctx, func(h Hidden) ([]byte, error) { return s.line(h, question) })
}
