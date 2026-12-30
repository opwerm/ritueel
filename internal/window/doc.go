// Package window shows ritueel in a window of its own: the installed Chrome or Chromium, started by ritueel with an empty
// profile and reached over a private channel. The command `ritueel app` opens it.
//
// # The parts
//
// Package browser finds the browser, starts it, watches its memory and ends it. Package devtools is the channel. Package
// question is the page that asks for a secret or for a yes, and the judgement of an answer. This package puts them
// together. Package yes gives the yes of that page to a ceremony.
//
// # Two pages
//
// The window has two origins. The app page ([AppOrigin]) is any set of files that the caller gives; it shows things, and
// all that it can do is to send three messages. The question page (question.Origin) takes the yes, a PIN and a passphrase.
// ritueel sends the window there and back. An answer counts only when the browser reports that it came from the question
// page.
//
// After a question the window shows a quiet page of the same origin, which takes no answer. The app page comes back when no
// key was pressed there for a moment, so it does not hear a person who types on. A caller that asks more than one question
// holds the window for the whole piece of work ([Window.Hold]). Then the quiet page stays between the questions.
//
// Every request of the window is answered by ritueel itself, or refused. There is no server, and nothing goes to the
// network. ritueel opens no port.
//
// # The messages of the app page
//
// A script of the app page sends them with fetch, each with the header Content-Type: application/json. The window does not
// know what they mean. It gives them to the [Program].
//
//	GET /view?after=N   waits until the state is newer than N, then answers {"number":M,"view":{...}}. N is 0 for a new page.
//	POST /act           one wish of the person, answered with 202 when it is taken
//	POST /preview       what would come out of a wish, answered with JSON
//
// A message is one JSON object of at most 64 KiB under the rules of package strictjson, and a member that the program does
// not know is refused. The other answers are 400 (not known), 403 (not from a script of the app page), 405, 413 (too large),
// 409 (not now) and 500 (a fault of the program). None of them says more than that.
//
// 409 is the answer while a question is open and while the window is held, for an act beside another act, and for a view or
// a preview when the page sends the next one. A page that gets it for its newest view waits a moment and asks again. Each
// loading of the page starts with nothing: what it shows comes from the view.
//
// A waiting view keeps nothing else waiting. It ends at once when the window closes, when the page is loaded anew and when a
// question comes. From the moment a question opens the app page gets no state, also none that was ready before.
//
// # What is checked at the start
//
// A new version of the browser comes every few weeks, and it can do something else with a setting. So [Open] does not trust
// a version. Before the app page loads it tries, with the browser that runs and in the window itself, what the settings do:
//
//   - The way to the network: an address in numbers and a name are not found, because every search fails.
//   - The app page: with the rules that the app page gets, a page cannot take the whole screen, cannot open another window
//     or one that stays above the others, and has none of the powers that the rules take away, the clipboard among them.
//     The browser names the right origin for it.
//   - WebRTC, which follows no rule of a page: it tries, finds no address to speak from, and waits for no answer.
//   - The separate processes: a frame of the other origin has a script engine of its own.
//   - The page cache: a page that was left is gone when the window comes back, and the browser says that the cache is off.
//   - The question page itself, with a made-up text: each key comes as one message from the right origin, and the field
//     holds only dummy characters.
//   - The extensions are only those that are built into the browser, and no policy of the computer is active. A policy can
//     add extensions, send the pages elsewhere or forbid the channel, and this package does not judge which one is harmless.
//
// A check that looks for something that must not happen also needs a sign that it would have happened: that the browser
// tried, or that it names the setting as the reason. Without the sign the check fails. When a check fails, Open refuses with
// a browser.Refusal that names the check and the version. Only a version older than the first tested one is refused by its
// number.
//
// On a computer without a way to other computers WebRTC does not try to send, whatever its settings are. Its check is left
// out there, so it does not cover a network that comes while the window is open.
//
// The checks see only what they try. That WebRTC sends no packet, that no process of the browser opens a network connection of another kind, and that no
// process holds a whole secret, is tested with the browser that is installed where the tests run, and not at each start.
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
