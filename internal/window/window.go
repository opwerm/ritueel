package window

import (
	"context"
	"io/fs"

	"ritueel.id/ritueel/internal/window/question"
)

// AppOrigin is the origin of the app page. The name does not exist anywhere (RFC 2606).
const AppOrigin = "https://ritueel.invalid"

// Asker asks a person. It is what a prompt of the engine needs of a window: one method for each secret, whatever its
// name, and one for the yes to a plan.
type Asker interface {
	// Secret asks for a PIN or a passphrase, once. The caller clears what it returns.
	Secret(ctx context.Context, q question.Secret) ([]byte, error)
	// Confirm returns nil only for a yes to the plan that was shown.
	Confirm(ctx context.Context, p question.Plan) error
	// Hold keeps the app page away until release is called. An engine holds the window for a whole piece of work, from
	// before its first question until after its last: otherwise the app page comes between two questions, and it could
	// hear a person who types on.
	Hold(ctx context.Context) (release func(), err error)
}

// Options say what the window shows.
type Options struct {
	// App holds the files of the app page. The page itself is index.html.
	App fs.FS
	// Getenv reads the environment of the person.
	Getenv func(string) string
	// Headless opens no window that a person can see. It is for tests.
	Headless bool
}
