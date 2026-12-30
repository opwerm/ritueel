// Package stophelp gives each stop that a person can meet one short help code, a sentence of plain words and
// what to do (record 0018, rule 16). The pages of docs/help.md say the same, and a test holds them to
// this table. internal/weblink takes from it the codes that it has an address for.
//
// Many reason codes of the engine stand under one help code, where the person does the same thing. Each
// text has to be true for every reason under it, also for a stop in the middle of a ceremony: a new
// reason is added to an entry only after its message was read.
package stophelp
