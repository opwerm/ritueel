// Package window shows ritueel in a window of its own: the installed Chrome or Chromium, started by ritueel with an empty
// profile and reached over a private channel. No command opens it yet.
//
// # The parts
//
// Package browser finds the browser, starts it, watches its memory and ends it. Package devtools is the channel. Package
// question is the page that asks for a secret or for a yes, and the judgement of an answer. This package puts them
// together.
//
// # Two pages
//
// The window has two origins. The app page ([AppOrigin]) is any set of files that the caller gives; it shows things, and
// the one thing that it can do is to ask for a step ([Window.Steps]). The question page (question.Origin) takes the yes, a
// PIN and a passphrase. ritueel sends the window there and back. An answer counts only when the browser reports that it
// came from the question page.
//
// A caller that asks more than one question holds the window for the whole piece of work ([Window.Hold]). Between two
// questions the window then shows a quiet page of the same origin, which takes no answer. Otherwise the app page comes
// between them, and it could hear a person who types on.
//
// Every request of the window is answered by ritueel itself, or refused. There is no port and no server, and nothing
// goes to the network.
//
// # What is checked at the start
//
// The version of the browser is one that the tests of this package ran with. The browser has only the extensions that are built into it.
// No policy of the computer is active: a policy can add extensions, send the pages elsewhere or forbid the channel, and
// this package does not judge which one is harmless. [Open] refuses otherwise, with a browser.Refusal that names the
// reason.
//
// # The end
//
// When the person closes the window, when the browser dies and when the channel is cut, the open question is answered with
// no (question.ErrClosed), the browser is ended and its folder is gone. [Window.Done] is closed after that. When ritueel
// itself is killed, the browser ends too, but its folder stays until the next start (package browser).
//
// # What stays open
//
// A script in the app page can draw a false question. An answer to it never counts, and the page cannot reach the network.
// But it hears what is typed there, and after a click it can copy that to the clipboard, where other programs read it. The
// page cannot take the whole screen and cannot open a window above the others. A word that only the question page shows, so
// that a person can tell the two apart, is decided later.
//
// Another program of the same person can read the memory of the browser where the system lets one process look into another
// (the setting ptrace_scope is 0), and there it can find what is typed. On X11 any program can also hear every key and
// press keys itself.
//
// The memory of ritueel is protected by the caller, before [Open]: with Process of atoom.id/common/harden (record 0017).
// Open cannot check it, because that package does not tell whether Process has run.
package window
