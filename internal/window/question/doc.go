// Package question asks a person one thing at a time on a page of its own: a PIN, a passphrase, or whether something may
// start. It holds the page, the open question and the judgement of an answer. It knows no browser: the window gives it a
// way to show the page ([Shower]), asks it for the files of the page ([Desk.Get]) and gives it what the page said, together
// with the origin that the browser named ([Desk.Message]).
//
// # The forms
//
//   - [Desk.Secret]: one secret whose rules only the caller knows, such as the passphrase of an old key.
//   - [Desk.Choose]: a new PIN or a new passphrase, typed twice.
//   - [Desk.PINs]: the PINs of one or two cards, one after the other. Each field names its card.
//   - [Desk.Confirm]: the yes to a plan that signs. The person types a name.
//   - [Desk.Begin]: the button of a step that signs nothing.
//
// # The page
//
// The page has an origin of its own ([Origin]) and is written by hand, with no package of anybody else. Its policy
// ([Policy]) lets it load its own script and its own style and nothing more. Everything that it shows comes from the
// program with the question. A plan opens at its top, and its button counts only after the end of its list was on the
// screen. The colours and the type are those of the app: look.json holds them, and a test compares.
//
// # What counts as an answer
//
// Each time the page is loaded it gets a new number that nobody can guess. An answer counts when it comes from the origin
// of the page and carries the number of the question that is open now. The number is used up by the answer. So a second
// click, an answer to an earlier question and a word from another page change nothing.
//
// The yes to a plan is a name, typed by the person, and then a button: the name of the root or of the owner, or the e-mail
// address when the page cannot show the name as it is. The program compares it, and asks for the plan again: when its
// digest is not the one that was shown, nothing starts ([ErrPlanChanged]). When the window ended in the meantime, nothing
// starts either.
//
// # What is refused at the field
//
// The page knows the rules of a PIN and of a passphrase ([What]). It says at the field what is wrong before anything else
// gets the entry, so a card is never asked about a PIN that it cannot take, and the words say that no try is spent. The
// script of the page counts and speaks first, while the person can still correct the entry. The program judges every entry
// itself, and never relies on the script.
//
// # After a question
//
// A person can type on when a question ends, and the last keys of a PIN may not reach another page. So the window goes to a
// quiet page of this package first. It says that nothing is asked and takes no answer, and the window goes back when no key
// was pressed on it for a moment. A caller can hold the desk for a whole piece of work ([Desk.Hold]). Then the quiet page
// stays between two questions.
//
// # Secrets
//
// Every key press comes at once and goes into a mapping that is locked into memory (atoom.id/common/harden, record 0017).
// The field of the page holds dummy characters, so the browser never has the whole of a secret that is typed key by key.
// For that reason the page has no "Show what I type": it would put the whole secret into the browser. A new secret is typed
// twice instead.
//
// A text that comes in one piece, from the clipboard or from an input method, is in the browser as a whole, and while an
// input method writes a word the field holds it. The page says so. No field invites a password manager.
//
// The mapping is wiped at the end of every question, and an entry that is refused is never copied out of it. What
// [Desk.Secret], [Desk.Choose] and [Desk.PINs] return are copies that the caller clears.
package question
