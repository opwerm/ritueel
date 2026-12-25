// Package prompt asks a person for a passphrase at a terminal, with the echo off, and gives it to
// the software key store as a [software.PassphraseSource]. It asks for a PIN of a card in the same way
// ([Source.PIN]), and for both PINs of a day-to-day card in one call ([Source.CardPINs]). What this
// comment says of a passphrase holds for a PIN, except that a PIN has no way for a script at all: no
// descriptor, flag, environment variable or file gives one.
//
// The package reads nothing but a terminal. A passphrase is not an argument, a flag or an
// environment variable (record 0002, rule 3); the way for a script is the descriptor source of
// internal/passfd. The terminal is an interface ([Terminal], with [Hidden] for the time of the
// entry), so that a test scripts it without one. [NewTerminal] is the real one, built for Linux
// and the BSD family (macOS included); on any other system nothing is a terminal and a read is an
// [ErrUnsupported].
//
// # Where the questions go
//
// The questions and the line break after each entry go to the stream that the caller gives to
// [NewTerminal]; the code enforces no particular stream. The commands are to give the one for
// messages to a person and never standard output (that is their rule, not this package's). What was
// typed is never written.
//
// # Tries
//
// The source counts no tries. The caller may ask again after [ErrMismatch] and after a refusal of
// the rule of a passphrase ([software.ErrPassphrase]), and after nothing else: not after
// [ErrNoEntry] (Ctrl-D), not after [ErrRead], and never after [ErrInterrupted] or [ErrRestore],
// which end the source for good. A restore failure is never retried: the terminal may still be
// quiet, and the error tells the person how to get the echo back (stty sane). It is returned as
// that error alone (it matches neither [ErrMismatch] nor a rule refusal, whatever failed before),
// and every later call returns it again with no read and no write. A ceremony allows three tries at the
// terminal: that loop is the caller's, around a [software.Session] that was told to forget what
// did not open a file.
//
// # What happens to the terminal
//
// A read takes the settings of the terminal once, switches the echo off (canonical mode stays on, so
// the kernel hands over whole lines) and then waits with poll on two descriptors: the terminal and
// a wake pipe. The terminal is read only when it is readable, and in canonical mode that means a
// whole line is there, so the read returns at once. No goroutine ever blocks in a read of the
// terminal, so an abandoned read cannot take a later line or switch the echo on under a later
// reader. A new passphrase is typed twice with one save and one restore around both entries: the
// echo is off from the first question to the end of the second entry.
//
// The settings are put back to what they were on every path of the program: a line, a read error,
// a mismatch, a refusal of the rule, a panic, a signal, and the end of the context. They are put
// back first, and only then are the handlers of the signals removed, so that a signal in between is
// caught and not left to end the process with the echo off. One hidden prompt runs at a time in
// the process (a lock from the switch off to the restore).
//
// Input that was typed ahead is discarded: what was typed before the prompt, so that it is not
// echoed and read as the entry, and, when the settings are put back, whatever was typed and not
// read, which includes what a person typed ahead for the next prompt of the program. Both are done
// with the call that flushes the input queue, not with the form of the settings call that waits for
// the output to drain, which can block when output is stopped or the process is in the background.
//
// At the end of the input (Ctrl-D on an empty line) and for a line that did not end with Enter the
// call returns [ErrNoEntry], with its own plain words and no rule text, and the settings are put
// back.
//
// # Signals
//
// For the time of the read the package installs handlers for SIGINT, SIGTERM, SIGHUP, SIGQUIT and
// SIGTSTP (the Ctrl-Z) with os/signal and removes them when the settings are put back. A signal in that time is consumed:
// it does not end the process, the terminal is put back, and the call returns [ErrInterrupted]. So
// the caller must end the program on [ErrInterrupted]. A signal that arrives between the last
// read and the restore is counted too, and the entry is thrown away. After [ErrInterrupted] the
// [Source] is unusable: every later call returns it again, and a loop over tries must never retry
// it. The end of the context is handled the same way.
//
// What cannot be guaranteed: SIGKILL, a crash of the runtime, a power cut and a lost terminal leave
// the terminal as it was at that moment. A person who suspends the program at a hidden prompt with
// Ctrl-Z gets the echo back and the call returns [ErrInterrupted]: the ceremony ends, and the program
// is not suspended. The person's remedy for the rest is the command stty sane (or reset).
//
// # Limits of what is typed
//
// A terminal hands over at most its own line limit (about 4095 bytes on Linux, less on some other
// systems), so a longer passphrase, such as one of an exported file, cannot be typed and must come
// through the descriptor. A line that does not end in a line feed (the end of the input), one that
// is longer than the buffer, and one with a NUL byte are refused. On a real terminal a carriage return
// is the Enter key: the terminal turns it into a line feed, so it ends the line, and what follows
// it is discarded with the rest of the input; the entry never holds one. Only an input that is not a
// terminal's own line (a scripted one) can hold a carriage return in an entry, and that is refused.
//
// # Errors worth a sentence
//
// When the terminal hangs up during the wait, the call ends with the failure to put the terminal
// back, which is what the person is told (the read failure is only in its text), and the source is
// dead like after any restore failure.
//
// # Bytes, not text
//
// A passphrase is compared and kept as bytes, with no Unicode normalisation. A passphrase with
// letters outside ASCII must be typed the same way every time and on every system: the same letter
// can be one character or two (a composed form or a base letter and a mark).
//
// # What is cleared and what is not
//
// The buffers that this package made and the line that it returns are cleared after use (the
// caller clears the returned line). The kernel's own buffer of the terminal is out of reach; the
// input that was typed and not read is thrown away when the terminal is put back.
package prompt
