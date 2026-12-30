package window

import (
	"context"
	"io/fs"

	"ritueel.id/ritueel/internal/window/question"
)

// AppOrigin is the origin of the app page. The name does not exist anywhere (RFC 2606).
const AppOrigin = "https://ritueel.invalid"

// Asker asks a person. It is what a prompt of the engine needs of a window: one method for each form of a question. The
// caller clears every secret that it returns.
type Asker interface {
	// Secret asks for a PIN or a passphrase whose rules only the caller knows, once.
	Secret(ctx context.Context, q question.Secret) ([]byte, error)
	// Choose asks for a new PIN or a new passphrase, typed twice.
	Choose(ctx context.Context, c question.Choice) ([]byte, error)
	// PINs asks for the PINs of one or two cards.
	PINs(ctx context.Context, p question.PINs) ([][]byte, error)
	// Confirm returns nil only for a typed yes to the plan that was shown.
	Confirm(ctx context.Context, p question.Plan) error
	// Begin returns nil only when the person pressed the button of a step that signs nothing.
	Begin(ctx context.Context, s question.Step) error
	// Hold keeps the app page away until release is called. An engine holds the window for a whole piece of work, from
	// before its first question until after its last: otherwise the app page comes between two questions, and it could
	// hear a person who types on.
	Hold(ctx context.Context) (release func(), err error)
}

// Options say what the window shows.
type Options struct {
	// App holds the files of the app page. The page itself is index.html.
	App fs.FS
	// Program answers the messages of the app page.
	Program Program
	// Getenv reads the environment of the person.
	Getenv func(string) string
	// Headless opens no window that a person can see. It is for tests.
	Headless bool
}
