package goalterm

import (
	"slices"
	"strings"

	"ritueel.id/ritueel/internal/app"
	"ritueel.id/ritueel/internal/next"
)

// plain are the characters that a shell takes as they are.
const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./+:@%,=-"

// word writes a path as one word of a shell.
func word(s string) string {
	if s != "" && s[0] != '-' && strings.Trim(s, plain) == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// same are the present commands that do what ran (record 0022, rule 8). Every ceremony of a goal is one apply. No line
// holds a secret or the digest of a plan: each apply asks for both again.
func (w *walker) same(changed bool) Done {
	var d Done
	imported := false // an old key is taken in by one of the commands
	for _, r := range w.runs() {
		imported = imported || r.ExportFile != ""
		line := []string{"ritueel", "--dir", word(r.Bundle), "apply"}
		if r.Revoked != "" {
			line = []string{"ritueel", "--dir", word(r.Bundle), "revoke", "--card", word(r.Revoked), "--reason", word(r.Reason)}
		}
		if r.ExportFile != "" {
			line = append(line, "--import", word(r.ExportFile))
		}
		if r.KeyDir != "" {
			line = append(line, "--key-dir", word(r.KeyDir))
		}
		if r.EndNotices != "" {
			line = append(line, "--revocation-dir", word(r.EndNotices))
		}
		if r.AdminProfile != "" {
			line = append(line, "--admin-profile", word(r.AdminProfile))
		}
		if r.CeremonyProfile != "" {
			line = append(line, "--ceremony-profile", word(r.CeremonyProfile))
		}
		d.Same = append(d.Same, strings.Join(line, " "))
	}
	if cloudRan(w.runs()) {
		d.Notes = w.cloudNotes()
		return d
	}
	if i := slices.IndexFunc(w.runs(), func(r app.Ran) bool { return r.Kind == next.CardAnswer }); i >= 0 {
		sharedSame(&d, w.runs())
		if w.resumed {
			d.Notes = append(d.Notes, startedBefore)
		}
		return d
	}
	if w.way == waySign {
		d.Notes = []string{
			"apply signs a request that lies in requests/ of that folder, with its limits in want/delegations/, and has no certificate yet. This goal wrote both. The request is signed now, so apply has nothing more to sign for it.",
			"Plug in one of the two root cards, or name the port with --card-port.",
		}
		if w.resumed {
			d.Notes = append(d.Notes, startedBefore)
		}
		return d
	}
	if changed {
		// a renewal writes no wanted file, and it signs with a card that is in use already
		first := "The commands sign what ritueel.yaml and want/ of that folder say, which this goal wrote. Run them in this order in a copy of the folder as it was before the goal, with ritueel.yaml and want/ as they are now."
		if w.goal == goalRenew {
			first = "The commands renew what is due in that folder. Run them in this order in a copy of the folder as it was before the goal."
		}
		d.Notes = []string{first}
		if w.goal == goalSigningKey {
			d.Notes = append(d.Notes, "Sign in to AWS first: apply takes the session of the admin role from --admin-profile.")
		}
		if w.goal != goalRenew && w.goal != goalSigningKey && !w.noNewCard {
			d.Notes = append(d.Notes, "A new card needs a PIN of its own first. No command of ritueel sets one: the goal did it, so set it with the tool of the maker of the card.")
		}
		d.Notes = append(d.Notes, "Plug in the cards of one step at a time, or name the port with --card-port.")
		if w.resumed {
			d.Notes = append(d.Notes, startedBefore)
		}
		return d
	}
	d.Notes = []string{
		"The commands sign what ritueel.yaml and want/ of that folder say, which this goal wrote. Run them in this order, with the same files, in a bundle in which nothing was done yet.",
	}
	if w.software {
		d.Notes = append(d.Notes, "apply writes the keyring file too, as keyring.gpg in the trust set of that folder.")
	}
	folders := "The folder of --revocation-dir of the first run that uses it must be empty then."
	if imported {
		d.Notes = append(d.Notes, "The goal wrote the file want/roots/openpgp.yaml step by step. The first command takes the old key in and needs a file that lists that key alone: leave the lines of the keys on root cards out, say encryption: false, and put them back after it.")
		folders = "The folders of --key-dir and --revocation-dir of the first run that uses them must be empty then."
	}
	d.Notes = append(d.Notes, folders,
		"Each card needs a PIN of its own first. No command of ritueel sets one: the goal did it, so set it with the tool of the maker of the card.",
		"Plug in the cards of one step at a time, or name the port with --card-port.",
		"The second copy of the files that can end a key is a plain copy of the folder of --revocation-dir.",
	)
	if w.resumed {
		d.Notes = append(d.Notes, startedBefore)
	}
	return d
}

const startedBefore = "Only the steps of this run are listed. The goal was started before."

// sharedSame is what "Same as" says of a root on the two cards of a GPG key: the bundle of the key answered for its cards, and before that the
// bundle of the root wrote its requests, which is no ceremony and so is not among the runs.
func sharedSame(d *Done, runs []app.Ran) {
	if birth := slices.IndexFunc(runs, func(r app.Ran) bool { return r.Kind == next.CompanyBirth }); birth >= 0 {
		d.Same = append([]string{strings.Join([]string{"ritueel", "--dir", word(runs[birth].Bundle), "apply"}, " ")}, d.Same...)
	}
	d.Notes = []string{
		"The first command writes a request for each card into requests/ of the folder of the root. Before each command in the folder of your GPG key, copy one request folder into its requests/. After it, copy the folder back.",
		"A command that answers a request asks for a passphrase for the answer, and the command after it asks for it again. This goal used your passphrase followed by \" hand-over\".",
		"Plug in both root cards for the last command, or name the ports with --card-port. The folder of --revocation-dir must be empty.",
	}
}
