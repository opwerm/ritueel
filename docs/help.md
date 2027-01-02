# Help codes

When a step cannot go on, the app of ritueel is designed to say first what is unchanged, then what to do, and then a short code. This page has one part for each code.

The app is built in part and is in no release yet, and the commands of ritueel 0.2.0 show no help code. Some messages of the command line name a longer reason, and `--output json` lists it. Search this page for that name. Some steps that this page speaks of are not built yet.

## touch-late

**The touch came too late. A card waits about 15 seconds for a touch.**

- **What is unchanged:** Nothing that you use is lost, and nothing is published. The plans that are done stay done.
- **What to do:** Go on with the same step if ritueel offers it: it starts again from its first touch. If ritueel says that a plan is open, end that plan as the message says, and make it again. Touch the card that blinks, on its gold contact.

## card-unplugged

**A card was unplugged, or did not answer, while ritueel needed it.**

- **What is unchanged:** Nothing that you use is lost, and nothing is published. The card may have signed once before it went away. ritueel does not ask it for that signature again.
- **What to do:** Plug the same card in again. Go on with the same step if ritueel offers it. If ritueel says that a plan is open, end that plan as the message says, and make it again.

## fingerprint-differs

**The fingerprints differ. The request file is not from the key that the service showed you.**

- **What is unchanged:** Your root signed nothing, and nothing is published.
- **What to do:** Do not use this file. End this plan. Make a new request on the service, bring it here yourself and compare the fingerprints again. If they differ again, find out who can change the file on its way to you, before you sign anything.

## card-refused

**A root card refused to sign.**

- **What is unchanged:** That signature was not made. Nothing is published.
- **What to do:** Read the message. Do not reset the card: a reset erases its keys.

## pin-wrong

**A card did not take a PIN or a PUK.**

- **What is unchanged:** Your keys are still there. One try of that PIN or PUK may be used. A card blocks it after a few wrong tries.
- **What to do:** Do not guess. Read the message before you run the step again: it can send the same PIN and use another try. The message names the card and the PIN. It is not the PIN that you use for websites.
- **Reason names:** `wrong-pin`

## pin-few-tries

**A PIN or a PUK of this card has too few tries left, so ritueel did not send it.**

- **What is unchanged:** This stop used no try. The keys on the card are still there.
- **What to do:** One try left? Stop and look up the PIN before you type again. Use the PIN or the PUK once, correctly, with the tool of the card maker: that gives the tries back. For the PIN of a root card with two tries left, ritueel cards check-pin does the same. If you are not sure of it, do not try. Do not reset the card: a reset erases its keys.
- **Reason names:** `pin-tries-low`

## pin-locked

**A root card is locked. Its PIN was wrong too often, and the card takes no PIN now.**

- **What is unchanged:** Your keys are still on the card. The lock signed nothing and changed no key.
- **What to do:** Unlock the card with `ritueel cards unlock CARD`: you type the passphrase of its locked file and choose a new PIN, and the keys stay. If the message says that the card cannot be unlocked, or the locked file or its passphrase is gone, the card counts as lost: use your other root card and follow the guide for a lost root card. Do not reset the card: a reset erases its keys.
- **Reason names:** `pin-locked`, `puk-locked`

## pin-factory

**The card, or what was typed, still has a value from the factory.**

- **What is unchanged:** ritueel did not send it, and no try is used.
- **What to do:** Set your own PIN, PUK and management key as the message says. Then run the step again. Keep them where you will find them.
- **Reason names:** `pin-default`

## pin-not-sent

**ritueel did not send a PIN or a PUK to the card.**

- **What is unchanged:** This stop used no try. Your keys are still there.
- **What to do:** Read the message: it says why, such as two new values that differ, a value that the card does not take, or a value that ritueel keeps in a locked file and you never type.
- **Reason names:** `pin-not-sent`

## card-missing

**ritueel did not find the card that it needs.**

- **What is unchanged:** Your keys are still there. Another card is only asked which card it is, and gets no PIN.
- **What to do:** Plug in the card that the message names, with its serial number. Then run the step again.
- **Reason names:** `card-unknown`

## card-busy

**Another program is using the card.**

- **What is unchanged:** The card and its keys are as they were.
- **What to do:** Close that program. For GnuPG run `gpgconf --kill scdaemon`, or end the smart card service of the computer. Then run the step again.
- **Reason names:** `card-held`

## card-not-usable

**This card cannot do what the plan needs: it is too old, or a touch setting is fixed.**

- **What is unchanged:** No key was made or loaded on it. Its keys are still there.
- **What to do:** Use another card. Do not reset this one to force it: a reset erases its keys.
- **Reason names:** `firmware-old`, `touch-fixed`

## card-not-empty

**A place on the card that ritueel needs is not empty.**

- **What is unchanged:** What is on the card stays there. ritueel does not write over it.
- **What to do:** Use an empty card. Do not reset this one before you know what is on it: a reset erases its keys. ritueel takes a card for root keys only when all its places for keys are empty.
- **Reason names:** `slot-occupied`

## card-not-for-this

**ritueel does not use this card, or this name, for this step.**

- **What is unchanged:** Nothing is written to the card.
- **What to do:** The message says why: the card was lost before, it belongs to an older key, it is a root card, it was set up with other keys, it holds other keys than your records name, or the name was used before. Take the card or write the new name that it asks for.
- **Reason names:** `card-keys-differ`, `card-of-other-keys`, `lost-card`, `old-card`, `root-card`, `root-card-as-day-card`, `name-bound-under-an-earlier-key`

## card-file

**A card file in your bundle, or the card name that you gave, does not fit.**

- **What is unchanged:** Your cards are not touched.
- **What to do:** Read the message. It names the file, or the serial numbers. Correct the card file or give the serial number.
- **Reason names:** `card-file-invalid`, `card-serial-twice`, `card-name-of-two-cards`, `no-such-card`

## passphrase-wrong

**A passphrase did not open a file, or the file is damaged.**

- **What is unchanged:** No key file is changed.
- **What to do:** Type it again with care, and check the keyboard layout. ritueel cannot find or reset a passphrase. Try another copy of the file too. Keep every copy.
- **Reason names:** `wrong-passphrase`, `passphrase-wrong`

## passphrase-not-accepted

**The new passphrase is not accepted.**

- **What is unchanged:** No key file that you had is changed.
- **What to do:** The message says why. Choose another passphrase that fits, and start the step again.
- **Reason names:** `passphrase-refused`, `pair-passphrase`

## old-backup

**The backup of an older encryption key did not open.**

- **What is unchanged:** Nothing was sent to the card. It keeps the old key, which still reads your old mail.
- **What to do:** Keep this card as it is. Check the passphrase. Take the backup from an earlier commit or another copy of the bundle, or load another card.
- **Reason names:** `old-backup-unopened`

## key-folder

**The key folder is not the one that this step needs, or a file in it cannot be used.**

- **What is unchanged:** No key in the folder is written over.
- **What to do:** Give an empty folder for new keys. For a key that you have, give its own folder or a copy that passed the check.
- **Reason names:** `key-dir`, `key-exists`, `key-file`

## output-folder

**ritueel cannot write to the folder that you gave for new files.**

- **What is unchanged:** Nothing in that folder is written over.
- **What to do:** Give an empty folder that you can write to, outside the bundle. The message says what is wrong.
- **Reason names:** `out-dir`, `pair-exists`, `revocation-dir`, `revocation-exists`

## recovery-pair

**A file of a recovery pair is damaged, or belongs to another pair.**

- **What is unchanged:** The files of the pair are not changed.
- **What to do:** Take the right file, or another copy of it. Keep every copy that you have.
- **Reason names:** `pair-file`, `pair-other`, `pair-public`

## revocation-file

**A revocation file is not the one that is needed, or cannot be read.**

- **What is unchanged:** This stop revoked no key.
- **What to do:** Take the file that was made at the birth of this key, for the reason that you chose. If you were checking a copy, keep the original and make the copy again.
- **Reason names:** `revocation-file`, `revocation-other-key`, `revocation-reason`, `revocation-not-of-birth`, `revocation-mismatch`, `revocation-invalid`

## other-root-card

**The other root card of the company must sign, and ritueel cannot use it.**

- **What is unchanged:** This stop revoked no key and added none.
- **What to do:** If you have the other root card, plug it in and run the same command again. If you were adding a root key and the other card is lost, revoke the key of that card first with `ritueel revoke`. If you have no root card left, no command can take the root away from its users. The message says what you do by hand.
- **Reason names:** `last-root`, `root-absent`

## revoke-finds-nothing

**ritueel found nothing on that card that it can revoke.**

- **What is unchanged:** Nothing is revoked.
- **What to do:** If the card is lost or stolen, do not stop here. Check the name or serial number of the card, read the message, and see what `ritueel status` says.
- **Reason names:** `nothing-to-revoke`

## key-not-to-end

**A day-to-day key that you named cannot be ended or added in this run.**

- **What is unchanged:** Nothing is ended, and nothing is added.
- **What to do:** Compare the fingerprint with what `ritueel keys publish --find-older` shows. The message says whether the key has ended already, belongs to another main key, or is not where ritueel looked for it.
- **Reason names:** `already-ended`, `no-such-key`, `two-main-keys`

## key-not-to-add

**A key that a server has cannot be added to your public key.**

- **What is unchanged:** Nothing is added. Your public key is as it was.
- **What to do:** Read the message. Is the key in your own copy already? Then leave it out. Can the file not be read? Then make it again with `ritueel keys publish --find-older` and `--save`. A key with an old, weak signature is added only by a run that ends it too.
- **Reason names:** `certificate-full`, `found-file`, `key-in-your-copy`, `weak-binding`

## export-file

**The exported key file cannot be used.**

- **What is unchanged:** Your own OpenPGP program and your key are as they were. Keep the key there.
- **What to do:** Export the secret key of the one right key again. Save it outside the bundle and outside its repository.
- **Reason names:** `import-refused`, `import-key-differs`, `import-in-bundle`, `primary-no-secret`

## old-key-needs-change

**Something on your existing key stops ritueel from signing it.**

- **What is unchanged:** Your key is as it was. Keep it in your own OpenPGP program.
- **What to do:** Change what the message names in your own OpenPGP program, export the key again and make the plan again. If the message says that the key may be revoked, check that first.
- **Reason names:** `adoption-limit`, `adoption-refused`, `extension-refused`, `no-live-user-id`, `revocation-unread`, `template-ambiguous`, `uncounted-newer`, `user-id-existing`, `user-id-local`

## written-file

**Something that is written in your bundle does not fit.**

- **What is unchanged:** Nothing is signed for it.
- **What to do:** The message names the file and the line or the value. Correct it and make the plan again.
- **Reason names:** `binding-refused`, `birth-not-due`, `expiry-bound`, `test-mark-changed`, `test-mark-user-id`, `user-id-not-live`, `user-id-text`

## key-ended

**A key has ended, ends soon, is revoked, or is not in your public key.**

- **What is unchanged:** An old encryption key still reads what was sent to it. Do not delete it or reset its card.
- **What to do:** Read the message. It says whether a new key is needed and what to write for one. Keep the old card.
- **Reason names:** `key-ending`, `key-expired`, `key-not-in-certificate`, `key-revoked`

## half-made-key

**An earlier run stopped while it made a key, and a half made key may be left.**

- **What is unchanged:** The keys that you used before are not touched. ritueel does not go on with the half made key.
- **What to do:** Read the message. It names the card or the label, and what to write in the root file. Do not reset a card that holds a key you use.
- **Reason names:** `birth-stopped`

## root-key-returns

**A root key that left the root, or the label of one, came back.**

- **What is unchanged:** The root keys that you have are not touched. A key that left never comes back.
- **What to do:** If you are adding a root key, give it a label that no root key had before, and let a card make it. If `ritueel check history` says this, do not edit or delete anything in the bundle, and compare it with another copy.
- **Reason names:** `root-returns`

## root-key-stays

**The day of an old root key is over, and ritueel does not end the key.**

- **What is unchanged:** Every root key counts as before, the old one too. Your yearly renewal goes on.
- **What to do:** Run `ritueel status`. It names each service that still depends on the old key alone. Bring a new request of that service over the same key and run `ritueel apply`. Another root key must sign it: when the plan names the old one, name the other card with `--with CARD` and a reason. Take out the wanted file of a service that is gone. Then run `ritueel apply` with the card of every root key at hand, the old one too. When its card is lost, revoke the key instead.

## plan-out-of-date

**The plan no longer fits: something changed, or too much time passed.**

- **What is unchanged:** This stop made no signature. Your keys are as they were.
- **What to do:** Make the plan again and read it. If ritueel says that a plan is open, end that one first, as the message says.
- **Reason names:** `bundle-changed`, `expiry-passed`, `export-changed`, `plan-differs`, `plan-stale`, `plan-too-old`, `plan-used`, `wanted-changed`

## other-version

**A file or a plan is from another version of ritueel.**

- **What is unchanged:** The file is not changed, and your keys are as they were.
- **What to do:** Use the copy of ritueel that made it, or a newer one. Do not edit the file.
- **Reason names:** `pair-version`, `plan-version`, `record-version-unknown`, `version-unsupported`

## clock-wrong

**The clock of this computer does not fit the plan or the key.**

- **What is unchanged:** This stop made no signature.
- **What to do:** Set the date and time right. Then make the plan again.
- **Reason names:** `clock-behind`, `time-before-key`

## bundle-busy

**Another ritueel works in this bundle at this moment.**

- **What is unchanged:** Nothing is changed. The other one goes on.
- **What to do:** Wait until the other ritueel has ended, or end it, and start the step again. If you have two windows open, close one of them.
- **Reason names:** `bundle-in-use`

## plan-open

**An earlier plan stopped and is still open.**

- **What is unchanged:** The plans that are done stay done. What the open plan made may still be in the bundle and the key folder.
- **What to do:** End the open plan first: `ritueel close`, with the name that the message gives. Then make a new plan. If it cannot be ended, keep everything as it is and ask the project for help, with no secret in your question.
- **Reason names:** `attempt-open`, `unfinished-ceremony`

## plan-stopped

**A plan stopped in the middle.**

- **What is unchanged:** The plans that are done stay done, and nothing is published. What this plan made so far stays where it is.
- **What to do:** Read the message. It says what is there now and how to end the plan. Do not delete files unless it says that you may.
- **Reason names:** `answer-stands`

## request-missing

**A service has not brought its new request, and its certificate is due for renewal.**

- **What is unchanged:** This stop made no signature. The certificate of the service stays valid until its own end.
- **What to do:** Ask each service that the message names for a new request for the same key, and put it into a new folder under requests/. To go on without one, run `ritueel apply` with `--allow-missing` and the name, as the message says.
- **Reason names:** `request-missing`

## bundle-damaged

**A file of your bundle is missing, changed, or does not fit the others.**

- **What is unchanged:** This stop does not touch the keys on your cards. Whether a file is lost shows when you compare with another copy.
- **What to do:** Do not edit or delete anything in the bundle. Run `ritueel check history`, and compare with an earlier commit or another copy.
- **Reason names:** `anchor-unknown`, `attempt-damaged`, `backup-missing`, `backup-wrong`, `chain-broken`, `closing-name-taken`, `file-digest`, `file-missing`, `file-unlisted`, `files-stand`, `fork`, `history`, `key-state`, `personal-set-continuity`, `personal-set-invalid`, `record-invalid`, `record-not-canonical`, `record-off-chain`, `sealed-secret-missing`, `sealed-secret-wrong`, `sealed-unlisted`, `set-stands`, `transcript-digest`, `trust-sequence`, `trust-set`, `trust-set-unlisted`, `unexpected-name`

## not-your-bundle

**The bundle does not end with the record that you noted.**

- **What is unchanged:** Nothing is changed.
- **What to do:** Check what you typed, and take the newest copy of the bundle. If both are right, do not trust this bundle until you know why.
- **Reason names:** `last-digest`

## check-incomplete

**A part of the check of your copy did not run.**

- **What is unchanged:** Your key and your copy are as they were.
- **What to do:** Read the lines of the check, and do what they ask. Keep the original key until a copy passes.
- **Reason names:** `not-run`

## nothing-to-do

**There is nothing here for this step to do.**

- **What is unchanged:** Nothing is changed.
- **What to do:** Check the name and the bundle that you gave. The message says what ritueel found.
- **Reason names:** `already-resolved`, `no-adoption`, `no-attempt`, `pin-not-locked`

## not-built

**ritueel cannot do this for this bundle, this key or this part of a card.**

- **What is unchanged:** Nothing is changed.
- **What to do:** Read the message. If a key or a card is lost or stolen, this stop does not protect you: end that key another way, with your own tools and the revocation files that you keep.
- **Reason names:** `adopted-key`, `ceremony-kind`, `no-born-key`, `not-personal`, `part-not-built`, `record-not-judged`, `renewal-refused`

## cloud-session

**The sign-in to AWS is missing, has ended, or is of another role than ritueel needs.**

- **What is unchanged:** This stop made no key and no signature. What was published before stays as it is.
- **What to do:** Take a new session of the role that the message names, and check the name of the AWS profile. Then start the step again. If ritueel says that a plan is open, end that plan first, as the message says.
- **Reason names:** `kms-session`

## cloud-address

**A setting on this computer sends the calls for AWS to another address.**

- **What is unchanged:** ritueel asked that address nothing.
- **What to do:** Take the setting away that the message names, and find out who made it. Whoever answers at another address could show you a false key. Then start the step again.
- **Reason names:** `kms-address`

## cloud-policy

**The rules of a key in AWS KMS let somebody do more than they may, or do not let the ceremony role sign.**

- **What is unchanged:** ritueel does not sign with a key that did not pass. It does not change its rules.
- **What to do:** Read the message: it says which rule. Look in the audit trail who changed the rules and what the key signed, before you change anything. Put the rules right with the admin role. Then start the step again. If ritueel says that a plan is open, end that plan first, as the message says.
- **Reason names:** `extra-sign-principal`, `kms-grants`, `kms-policy-admin`, `kms-policy-replica`, `kms-policy-sign`

## cloud-key

**A key in AWS KMS, or its replica, is not the one that ritueel expects, or cannot be used now.**

- **What is unchanged:** ritueel does not sign with a key that did not pass. It does not change or delete the key.
- **What to do:** Read the message: it says what is different. Check the account and the two Regions in ritueel.yaml. If somebody disabled the key or scheduled its deletion, stop that with the admin role and find out why. If the key is another one, do not use it.
- **Reason names:** `kms-account`, `kms-key-mismatch`, `kms-key-spec`, `kms-replica`, `kms-state`, `kms-tags`

## limit-reached

**Your bundle or your key is larger than ritueel can take.**

- **What is unchanged:** Your keys and your bundle are as they were.
- **What to do:** Do not delete or shorten anything in the bundle. Tell the project which message you got.
- **Reason names:** `backup-too-large`, `card-loads-full`, `encryption-keys-full`, `history-too-long`, `renewal-too-large`

## file-refused

**A request, an answer or a list of root keys did not pass a check.**

- **What is unchanged:** Nothing is signed from it, and a computer that checks a list keeps the list that it has.
- **What to do:** Do not use it. The message says which check failed. Get a new one from whoever made it. If it fails again, find out who can change it on its way to you.
- **Reason names:** `algorithm-unsupported`, `ca-bundle-mismatch`, `expired`, `insufficient-signers`, `issuer`, `key-mismatch`, `malformed`, `policy`, `possession-invalid`, `profile`, `proof-invalid`, `removal-invalid`, `request-mismatch`, `request-refused`, `rollback`, `sequence-conflict`, `signature-invalid`, `store-not-allowed`, `unknown-primary`, `unknown-signer`, `validity`

## not-published

**`ritueel keys publish` stopped before it did what you asked.**

- **What is unchanged:** This stop sent no public key to a key server. Your keys are as they were.
- **What to do:** Read the message. It says what stands in the way. Set that right and run `ritueel keys publish` again.
- **Reason names:** `bundle-settings`, `bundle-state`, `file-exists`, `in-bundle`, `no-key-server`, `no-public-key`, `server-list`, `server-silent`, `test-key`

## card-holds-key-in-use

**This card holds a key in use, so no part of it is reset.**

- **What is unchanged:** Nothing was deleted. The keys on the card are still there.
- **What to do:** Replace or end the key first. To end a real key today, use ritueel revoke and then ritueel apply. If it is ended on another computer, copy the newer folder here. A lost report does not end an encryption key: it stays in use until a new one replaces it. If no root card works any more, publish the stored revocation by hand and take the folder off the list.
- **Reason names:** `card-holds-key-in-use`

## card-key-gone

**Your records name this card for a key in use, but ritueel does not see that key on it.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Check that this is the card that your records mean. If the key is really gone from it, report the card as lost. Then look at this page again. A lost report does not end an encryption key: it stays in use until a new one replaces it.
- **Reason names:** `card-key-gone`

## card-in-plan

**A stopped plan or an open ceremony names this card, or a card that ritueel cannot tell apart from it.**

- **What is unchanged:** Nothing was deleted. The plan stays as it is.
- **What to do:** Go on with it, or end it. Then look at this page again.
- **Reason names:** `card-in-plan`

## card-folder-missing

**A folder on your list cannot be read, and this card may belong to it.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Bring the folder back from your backup, or take it off the list on purpose. Then look at this page again.
- **Reason names:** `card-folder-missing`

## card-not-readable

**ritueel could not read all that it needs about this card.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Close other programs that use the card, then look at this page again. A card that never says it can only be handled with the tool of the card maker, and that tool does not know which keys are in use.
- **Reason names:** `card-not-readable`

## card-records-not-read

**ritueel could not read your list, a folder or a plan, or a record in it. So it cannot say whether a key on this card is in use.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Repair or bring back what cannot be read: the list, the folder or the plan. Then look at this page again. Do not reset this card in another way before that.
- **Reason names:** `card-records-not-read`

## card-part-off

**The passkey part of this card is switched off.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Switch the passkey part on, then look at this page again.
- **Reason names:** `card-part-off`

## reset-blocked

**This card does not allow a reset of this part by ritueel.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Use the tool of the card maker. It does not know which keys are in use, so check your records first.
- **Reason names:** `reset-blocked`

## card-not-reset

**ritueel does not empty a server card.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Take the card file out of the folder when the service is gone. Then look at this page again.
- **Reason names:** `card-not-reset`

## card-opens-old-mail

**This card still opens old mail.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Keep this card. It opens your old mail.
- **Reason names:** `card-opens-old-mail`

## card-without-name

**This card has no name in your list.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Give the card a name first. You type that name to say yes. Then look at this page again.
- **Reason names:** `card-without-name`

## card-never-empty

**This card is marked as one that is never emptied.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Use another card. If the mark is wrong, take it away on the page of this card: type its name there, or its role when it has no name. Then look at this page again.
- **Reason names:** `card-never-empty`

## card-changed

**The card, your list or a folder is not as it was when you said yes.**

- **What is unchanged:** Nothing was deleted.
- **What to do:** Check that this is the card that you mean. Then look at this page again, and decide anew.
- **Reason names:** `card-changed`

## reset-unfinished

**ritueel began to empty a part of this card and did not see the end.**

- **What is unchanged:** The other parts of the card are as they were. The card itself says what is left of this part.
- **What to do:** Take the card out, put it back in and look at this page again. It says where the card stands. Then finish with a new yes, or leave the card as it is.
- **Reason names:** `reset-unfinished`

## maker-key-changed

**The part was emptied, and the card then showed another certificate of its maker than before.**

- **What is unchanged:** The other parts of the card are as they were.
- **What to do:** Put no key on this card. Keep it, and tell the project which message you got.
- **Reason names:** `maker-key-changed`
