// Package next chooses the next ceremony of a bundle and runs it. It is what `ritueel apply` and any other program that
// leads a person through a ceremony share (record 0018, rule 3), so it knows no terminal and no flag: it reads no
// standard input, names no flag in a text and prints only what package ceremony prints through its console.
//
// The order of the calls:
//
//   - [Open] opens the bundle folder and takes its lock. A second program that writes is refused with
//     [ReasonBundleInUse], and nothing changes. [Bundle.Close] lets go of it. One Bundle is for one ceremony: after a
//     run, or a fault, a caller closes it and opens the bundle again.
//   - [Bundle.Next] says which ceremony is next: from the wanted files, the history and the time, or from a saved plan.
//     It writes nothing and asks nothing.
//   - [Ceremony.MakePlan] makes the plan, but for a saved one, which has it already. No key and no card is needed.
//   - [Ceremony.Needs] says what a person has to bring for that plan: the cards by name and serial, the secrets by kind,
//     the folders, and the digest that the confirmation is for.
//   - [Ceremony.WritePlan] keeps the plan for later and ends there, or [Ceremony.Run] runs it with [Inputs]: the
//     folders, the ways to the cards, and an [Asker], who stands for the person.
//
// The package judges what the bundle says. How an answer reaches the program, such as a prompt, a field in a window or a
// descriptor, and every text about that way, belong to the caller. Its errors are those of package ceremony, which a
// caller maps to exit codes or to a page.
//
// [OpenToWrite] is the lock alone, for a program that writes to a bundle and runs no ceremony of this package, such as
// close and revoke.
//
// The ceremonies of a company's root are one table (company.go). The comment of package ceremony says how a new one is
// added.
package next
