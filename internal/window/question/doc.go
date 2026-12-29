// Package question asks a person one question at a time on a page of its own: a PIN or a passphrase, or whether a plan may
// start. It holds the page, the open question and the judgement of an answer. It knows no browser: the window gives it a
// way to show the page ([Shower]), asks it for the files of the page ([Desk.Get]) and gives it what the page said, together
// with the origin that the browser named ([Desk.Message]).
//
// # The page
//
// The page has an origin of its own ([Origin]) and is written by hand, with no package of anybody else. Its policy
// ([Policy]) lets it load its own script and its own style and nothing more. Everything that it shows comes from the
// program with the question. A plan opens at its top, and its button counts only after the end of its list was on the
// screen.
//
// A caller can hold the desk for a whole piece of work ([Desk.Hold]). Between two questions the page then says that nothing
// is asked, and it takes no answer.
//
// # What counts as an answer
//
// Each time the page is loaded it gets a new number that nobody can guess. An answer counts when it comes from the origin
// of the page and carries the number of the question that is open now. The number is used up by the answer. So a second
// click, an answer to an earlier question and a word from another page change nothing.
//
// The yes to a plan is the name of the root, typed by the person, and then a button. The program compares the name, and
// asks for the plan again: when its digest is not the one that was shown, nothing starts ([ErrPlanChanged]). When the
// window ended in the meantime, nothing starts either.
//
// # Secrets
//
// Every key press comes at once and goes into a mapping that is locked into memory (atoom.id/common/harden, record 0017).
// The field of the page holds dummy characters, so the browser never has the whole of a secret that is typed key by key. A
// text that comes in one piece, from the clipboard or from an input method, is in the browser as a whole, and while an
// input method writes a word the field holds it. The page says so. The
// mapping is wiped at the end of every question. What [Desk.Secret] returns is a copy that the caller clears.
package question
