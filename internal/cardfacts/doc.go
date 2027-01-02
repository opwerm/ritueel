// Package cardfacts fills a [cardview.Input]: it reads the person's list of owners and cards, every bundle folder that
// the list names, the stopped plans and the open ceremonies, and joins them with the facts of one card that were read
// already. It sends nothing to a card, writes nothing and prints nothing. It is the caller of whom the rules in the
// documentation of package cardview speak (record 0037).
//
// # A wrong "allowed" destroys a key for ever
//
// So what this package cannot read, does not find, or does not know is never left out:
//
//   - A folder that is missing, damaged, empty (the place of a USB stick that is not there) or of a later version is
//     given with [cardview.Folder.Readable] false, with what could be read, and named in [Result.NotRead]. The open
//     ceremonies of a folder that was not opened are not known, so [cardview.Input.PlansRead] is then false too. It is
//     also false when a card file cannot be read: it can be that of a server card, and nobody knows of which one.
//   - After the keys of the table below were given, every public key that stands in roots/, trust/ and requests/, and
//     every line of a journal of births, is held against them. One that no row of the table explained is given as a key
//     in use whose cards nobody knows, and a folder in whose completed files it stands is not readable.
//   - A key in roots/ that no record lists, and that no stopped birth left, makes the folder not readable: its records
//     were in a history that is not here any more. Files in trust/ and sealed/ that no record lists are a fault of the
//     history itself. A folder with settings and wanted files alone is a new one and has no key.
//   - Every word that a completed record says (a change, a key store, a type of a request, a purpose of a birth) must
//     stand in the tables of this package. Another word makes the folder not readable.
//   - A key has ended only when a completed record says so, and was never used only when the journal of births of a
//     closed ceremony says that this ceremony made it and no completed record names it. That is what this copy of the
//     folder says. A copy that was taken while the ceremony ran, and closed later, says it of a key that the folder
//     itself has in use. So package cardview asks the stronger yes, as for a key that ritueel does not know.
//   - [cardview.CardRecord.OldMail] is No for a card that no ceremony wrote under an earlier main key. It does not say
//     that the card opens no old mail. Package cardview refuses every card that shows an ended encryption key. A subkey
//     counts as one when any binding in its certificate, also an old one, lets it encrypt or does not say what it is for.
//
// # Rules for the page that asks
//
//   - [Read] takes no lock, so a ceremony can start after it. Just before a reset the page locks every folder
//     ([fsx.OpenLocked]), calls [Read] and [cardview.Of] again with a new read of the card, and goes on only when the
//     answer is the same. It holds the locks until the reset is done. The lists have no lock, so it calls [Read] once more
//     when everything else is done, just before the first command that changes the card. Package cardreset does all this.
//   - [Result.NeverEmpty] is asked beside the verdict. It comes from the same reading of the list as the names.
//   - The page shows [Result.NotRead], with the owner, the folder and the reason, beside a refusal. The words of the
//     refusal name no folder.
//   - To take a folder off the list is not enough when it lies in the default place: [Read] reads that place too, so a
//     folder that cannot be read there still refuses every card. What takes a folder off the list on purpose (issue 301)
//     must also move it out of the default place, or mark it as left out on purpose, and [Read] must then heed the mark.
//
// # Where each kind of key is read
//
//	kind of key                      read from                                         what the input gets
//	X.509 root key                   roots/<L>/root.json, ca-bundle.pem                RoleRoot
//	release primary of a company     roots/<L>/root.json, keyring.gpg                  RoleMainKey
//	backup recovery key              roots/<L>/recovery.pub.pem                        RoleBackupRecovery
//	  these three: on a card         store_ref of root.json                            that card, PartPIV, Yes
//	  in the cloud, in a key file    store of root.json                                NoCard
//	  ended                          ceremony.ReadCompanyState: Revoked, Retired       KeyEnded
//	recovery pair in software        roots/<L>/recovery-software-pair.json             RoleBackupRecovery, NoCard
//	main key made on a card          roots/<L>/root.json, the certificate              RoleMainKey, that card, PartPIV, Yes
//	main key that was taken over     roots/<L>/root.json, the certificate              RoleMainKey, NoCard
//	  published, standby, former     the newest completed certificate is not revoked   KeyInUse
//	  ended                          the newest completed certificate is revoked       KeyEnded
//	  can decrypt mail itself        RSA, with a flag for encryption or without flags  OpensMail
//	signing or sign-in subkey        requests of the completed records                 RoleSigning, RoleAuthentication
//	  on a card                      evidence, journal of births, copy of card file    that card, PartOpenPGP, Yes
//	  in the cloud                   store aws-kms                                     NoCard
//	  in a file, no card named       store software                                    NoCard
//	  in a file, for a card          store software                                    no card, No
//	  from before, or from a copy    no request of a completed record                  no card, No
//	encryption subkey                card_load of every plan                           RoleEncryption, the cards that hold it
//	  a card may hold it besides     a load that stopped, or was replaced              No
//	  never on a card                no load                                           NoCard
//	  from before the take-over      no make of ritueel                                no card, No
//	subkey that says no purpose      the binding in the certificate                    RoleEncryption
//	subkey that ended                revoked itself, or below a revoked main key       KeyEnded
//	intermediate of a company        requests of the completed records                 RoleOther, in use
//	key of a request that waits      requests/                                         RoleOther, in use, No
//	key of an open ceremony          its journal of births                             in use, and the ceremony is a Stop
//	key of a closed ceremony         its journal of births                             KeyNeverUsed
//	key that only a closed set has   trust/                                            RoleOther, in use, No
//	test key                         root.json, and every file of want/roots           RecordTest, WantedTest
//
// The words behind the rows are in tables.go. The test TestTheTableKnowsEveryKind fails when a plan, a record, a root
// file, a request or a plan of a goal gets a member, or the records a word, that no table of this package has.
//
// # What the list says of a card
//
//	member         what it does here
//	serial         which card an entry is for
//	name           [cardview.Input.CardName], and the names of a stopped plan or an open ceremony: see below
//	never_empty    [Result.NeverEmpty]
//	colour         nothing: a help for the eye
//	look, note     nothing: the person's own words, which are no proof of anything
//
// The same test holds the members of an entry to this table.
//
// # Names
//
// Two folders can use one name for two cards, and a name can move from one card to another. So:
//
//   - The name of a home is the name that the card has today, in the list or in the card file of the folder, never one
//     from an old record.
//   - A name in a stopped plan or an open ceremony becomes the serial number of every card that has it in the list, in
//     the folders of the same owner, or in the copies that the ceremony kept. A name that they do not know stays a name,
//     with a second entry that no card can have, because the same name in the folder of another owner must not explain
//     it. Package cardview then refuses every card.
//
// # What no record says
//
// These stay refused, or in use:
//
//   - Whether an intermediate is still in use. It stays in use after a newer one took its place.
//   - Whether a key whose end passed is still needed. It stays in use.
//   - Which cards hold a subkey that was made elsewhere.
//   - Whether the key of a request that waits, or that only a closed ceremony bound, is used elsewhere.
//   - Which key a closed ceremony left in a slot when its journal of births has no line for it. The card shows it as a key
//     that ritueel does not know.
package cardfacts
