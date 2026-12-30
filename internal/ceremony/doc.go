// Package ceremony is the engine of a ceremony: the files of one ceremony folder, the order in
// which they are written, and what a person reads while it runs (docs/reference/ceremony-record.md,
// "The order of writes"; record 0005, rules 9 to 13; record 0006, rules 8, 9 and 31 to 45).
//
// The package holds what writes the ceremony folder history/<ceremony>/:
//
//   - [Folder] is one ceremony folder and its state: new, planned, started, ended, transcribed,
//     recorded. [Folder.WritePlan] (or [Folder.Adopt] for a plan that an earlier run wrote)
//     comes first, then [Folder.Start] writes the attempt and creates the two journals, then
//     [Folder.End] closes them, then [Folder.WriteTranscript], then [Folder.Record] writes the
//     ceremony record last. A call out of order is an error and writes nothing. The first write
//     that fails stops the folder for good: nothing is retried and nothing is deleted (record
//     0006, rules 33 and 45).
//   - [Trace] is the place of the attempt and the two journals while the ceremony runs. The
//     file implementation is the one [Folder.Start] returns. The trace area of the stick (record
//     0005, rules 36 to 41) is a second implementation that a later version adds; the order of the
//     writes does not change with it.
//   - [Console] prints what a person reads and keeps the same lines, so that the transcript is
//     what was printed and nothing else (record 0006, rule 9). It writes no file: the caller
//     hands [Console.Transcript] to [Folder.WriteTranscript] after [Folder.End].
//
// The package also holds what comes before the folder, the find and the plan of the first apply of a
// software test root (docs/reference/ceremony-record.md, "The plan"; record 0005, rules 4 to 8, 13, 19
// and 20):
//
//   - [Find] reads the wanted files and the state of the bundle, through fsx, and says what is not
//     applied yet. It writes nothing and stores nothing. It knows one case, the first apply: a bundle
//     with no ceremony record, no trust set and no entry under roots/, with one wanted root file of the
//     kind x509 that is a test root. Every other state, and every root of a kind that is not built, is
//     refused with a text that says what to do. An open attempt is refused with the reason
//     [ReasonUnfinishedCeremony] (exit code 3), so apply makes no plan and runs none until it is closed.
//   - [MakePlan] builds the plan of a [Found]: it reads the clock once, draws the serials from
//     [Env].Rand, and writes the canonical bytes, the digest and the words ([PlanOut.Words]). The name
//     of the ceremony is its time and the command, 20261120T100000Z-apply. [ReadPlanOut] is the one way
//     a saved plan is taken: a strict reader of exactly the shape that MakePlan writes, which writes the
//     typed value again and requires the same bytes, so that the words a person confirms and the values
//     that a run executes come from one reading.
//   - [CheckKeyDir] is every refusal about the key directory that needs no key.
//
// It also makes the keys and the artifacts of the first apply of an X.509 test root ([MakeRoots]): the
// two keys, a root certificate and a removal authorisation for each, a root.json for each and the first
// trust set. It judges each artifact with code that did not make it (crypto/x509, encoding/asn1,
// encoding/pem and internal/rootlist, and not internal/pki, which made the certificate), and it
// writes no file of the bundle.
//
// [Run] is the whole of one ceremony after the refusals of the command line, and the only caller of
// [Folder]. It reads the history ([history.Inspect]) and refuses an open attempt; for a saved plan
// ([ReadSavedPlan], the form history/<ceremony>/plan.json that [CheckPlanPath] judges) it also refuses
// a plan that is stale ([ReasonPlanStale]), used ([ReasonPlanUsed]) or made by another program
// ([ReasonPlanVersion]), and a clock that is before the ceremony time ([ReasonClockBehind]). The key
// directory is judged by the key store before the person confirms. The person confirms by typing the
// first eight characters of the plan digest at a terminal, or a script passes the whole digest
// ([Confirm]); anything else is [ErrNotConfirmed] and writes nothing. Then come the plan folder, the
// attempt with the two journals, [MakeRoots], the journals read back from their files and checked
// again, the transcript, the artifacts (the root.json of each key, then the trust set), the ceremony
// record last, and the check of the history on the bundle that was written. A fault after the first
// write is a [*StoppedError].
//
// Every write goes through fsx.Writer, so a name that exists, a link and a temporary name are
// refused by the one place that knows the rules (record 0006, rules 31 to 33 and 44). A folder
// that may exist already (history/) is read first and made only when it is absent. Every file
// the package writes is read back by the strict reader of internal/ceremony/files that judges it,
// and compared with what was written. The ceremony record lists what the package read back from
// the disk, never what a caller says is there.
//
// The package returns its own error types. A caller maps them to an exit code; the package
// imports nothing of internal/cli.
//
// What a stop leaves behind is what the order of the writes leaves: a folder with a plan and
// copies is "planned", one with an attempt and no ceremony record is "started", and only the
// ceremony record makes a ceremony "recorded" (docs/reference/ceremony-record.md, "The states of
// a ceremony folder"). A zero or a nil [Folder], [Console] or [Trace] writes nothing and returns
// an error.
//
// # A new ceremony of a company's root
//
// Each kind of ceremony of a company's root is one entry in the table of each package that has to
// know it, and files of its own. The birth and the yearly renewal are the two examples, and the
// intermediate that the root signs (intermediate_*.go) is one that does all of the renewal and more. A
// new kind is added in this order:
//
//  1. Its formats, in internal/ceremony/files: the member of the plan and its shape ([files.ReadPlan]),
//     the change that applied names, and the shape of the record ([files.ReadRecord]). The page
//     docs/reference/ceremony-record.md says the same.
//  2. Its history, in internal/history/companykinds.go: one entry in companyCeremonies, and a file
//     with judge and, when the chain of records decides something, held. An attempt that does not fit
//     its plan is refused by the member attempt: only a plan with the member renewal has that check
//     already.
//  3. Its place here, in company_kinds.go: a planKind in run.go, and one entry in companyCeremonies.
//     The member due finds what the wanted files or the time ask for, and returns nil when that is
//     nothing. Put the entry before that of the renewal, which answers last. What was found goes into
//     a member of dueCompany of its own, with made set to true, and a method of [Found] tells it.
//  4. Its plan, in a file of its own: the function that makes it, a method of [PlanOut] that tells it,
//     one line in the switch of [ReadPlanOut] and one in [PlanOut.Words]. When the window confirms
//     it: its cards in windowCards and its question beside them (window_yes.go).
//  5. Its run, in a file of its own: the input is a member of [RunIn], and the run starts with
//     beginKind.
//  6. Its stop: close.go and close_change.go know what a stopped run may leave, and list it or refuse
//     it. A kind that writes a trust set and nothing else does as the renewal does
//     (standingCompanySet).
//  7. The choice, in internal/next: a [Kind] in next.go and one entry in company.go. A question or a
//     way to a card that no other kind has is a member of Asker or of Cards. A plan that needs more
//     than what was found, such as the verifiers of a request, has planWith and no plan.
//  8. The goal, in internal/guide/built.go: one row with the places where it works and its list of
//     steps. Without a row the goal says that it is not built.
//  9. The command line, in internal/cli/applyrun.go: one line in prepare, with the function that
//     judges its flags.
//
// The tables have a test that each entry is whole and that a plan is of one kind: add the new kind to
// its cases. Beside it a kind has the tests of its own files, a history that is spoiled in each way
// that judge refuses, a run that stops at each step and is closed, and a recorded bundle that ritueel
// check history finds clean.
package ceremony
