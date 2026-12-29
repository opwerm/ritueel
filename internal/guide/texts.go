package guide

// Kind is the name of a kind of step. Every step of a kind has the same words.
type Kind string

// The kinds of step that the engine does.
const (
	KindAdoptOldKey         Kind = "adopt-old-key"
	KindAdoptRootCard       Kind = "adopt-root-card"
	KindMakeMainKeys        Kind = "make-main-keys"
	KindMakeStandby         Kind = "make-standby"
	KindMakeCloudKeys       Kind = "make-cloud-keys"
	KindMakeFirstKey        Kind = "make-first-key"
	KindMakeTestRoot        Kind = "make-test-root"
	KindSetUpDailyCard      Kind = "set-up-daily-card"
	KindMakeDailyKeys       Kind = "make-daily-keys"
	KindMakeEncryptionKey   Kind = "make-encryption-key"
	KindLoadEncryptionKey   Kind = "load-encryption-key"
	KindAskCardSecrets      Kind = "ask-card-secrets"
	KindAnswerCardSecrets   Kind = "answer-card-secrets"
	KindMakeCompanyKeys     Kind = "make-company-keys"
	KindRenew               Kind = "renew"
	KindRevokeDailyCard     Kind = "revoke-daily-card"
	KindRevokeMainKey       Kind = "revoke-main-key"
	KindRevokeCompanyKey    Kind = "revoke-company-key"
	KindReplaceCompanyKey   Kind = "replace-company-key"
	KindRehearse            Kind = "rehearse"
	KindMakeTestKey         Kind = "make-test-key"
	KindExportOldKey        Kind = "export-old-key"
	KindStartBundle         Kind = "start-bundle"
	KindKeepKeyFolder       Kind = "keep-key-folder"
	KindPrepareCards        Kind = "prepare-cards"
	KindPrepareCloud        Kind = "prepare-cloud"
	KindFinishOwnKeys       Kind = "finish-own-keys"
	KindWriteWanted         Kind = "write-wanted"
	KindKeepRevocationFiles Kind = "keep-revocation-files"
	KindFetchRevocationFile Kind = "fetch-revocation-file"
	KindDeleteAnswers       Kind = "delete-answers"
	KindCheckResult         Kind = "check-result"
	KindPublish             Kind = "publish"
	KindStoreCards          Kind = "store-cards"
)

// StepText is the words of a kind of step. They are plain text: they are shown on a page, in a terminal and on the site.
type StepText struct {
	Kind Kind `json:"kind"`
	// Title is at most six words, on one line.
	Title string `json:"title"`
	// Does says what happens in the step.
	Does string `json:"does"`
	// After says what is true when the step is done.
	After string `json:"after"`
	// Stopped says what to do when the step stopped before its end.
	Stopped string `json:"stopped"`
	// Learn is the page that holds the reasons, as its path under docs without the ending.
	Learn string `json:"learn"`
}

// Sentences that more than one step says when it stopped.
const (
	closeAndApply = "Unplug the cards. Run ritueel status, which names the stopped run, then ritueel close with that name. Then run the step again."
	setUpRefused  = " If the run said that the card refused its Admin PIN, first write the next number as admin_pin_generation in the card file."
)

// Texts returns the words of every kind of step. The caller may change what it gets.
func Texts() []StepText {
	return []StepText{
		{
			Kind: KindRehearse, Title: "Practice with test cards first",
			Does:    "You do every step once with test keys and two spare cards. No real root card is used before that has worked.",
			After:   "You have seen every question and every touch once, and nothing real was at risk.",
			Stopped: "Start the practice again with a new test bundle. Nothing real was changed.",
			Learn:   "guides/run-a-drill",
		},
		{
			Kind: KindMakeTestKey, Title: "Make a test key",
			Does:    "You make a throw-away key with GnuPG, in a folder of its own, and export it to a file. The comment of the key is TEST ONLY.",
			After:   "A file holds a key that stands in for your old key. Your real key is not touched.",
			Stopped: "Make another test key in a new folder. Nothing depends on the first one.",
			Learn:   "guides/personal-openpgp",
		},
		{
			Kind: KindExportOldKey, Title: "Export your old key",
			Does:    "You export the key that you have now, with its private part, to a file outside the bundle.",
			After:   "A file holds a copy of your old key. The key itself stays where it is.",
			Stopped: "Delete the file and export again. The old key did not change.",
			Learn:   "guides/personal-openpgp",
		},
		{
			Kind: KindStartBundle, Title: "Start the bundle",
			Does:    "You make a new folder with ritueel new, and write the name and the address into ritueel.yaml. Both are signed into the keys.",
			After:   "The bundle stands. It holds no key yet.",
			Stopped: "Delete the new folder and make it again. Nothing depends on it yet.",
			Learn:   "guides/personal-openpgp",
		},
		{
			Kind: KindAdoptOldKey, Title: "Bring in the old key",
			Does:    "ritueel reads the file of the old key and writes an encrypted copy of it, and the files that can end it, to a folder outside the bundle. The key stays the same key. It signs its names and its end date again.",
			After:   "The bundle knows the old key, and the old key can sign for the new ones.",
			Stopped: "Run ritueel close with the name of the stopped run. Then run the step again with a new, empty key folder.",
			Learn:   "guides/personal-openpgp",
		},
		{
			Kind: KindMakeFirstKey, Title: "Make a first main key",
			Does:    "ritueel makes a new main key, seals it with a passphrase, and makes the files that can end it later.",
			After:   "The bundle has a main key, and no older key was needed.",
			Stopped: closeAndApply,
			Learn:   "reference/personal-openpgp",
		},
		{
			Kind: KindKeepKeyFolder, Title: "Keep the key folder safe",
			Does:    "You copy the key folder to two places, apart from the cards. Then you check each copy with ritueel check restore, and delete the exported file of the old key, if there is one.",
			After:   "The key and the files that can end it exist twice, and each copy opens.",
			Stopped: "Copy the folder again and check it. Keep the first copy until both checks pass.",
			Learn:   "guides/after-a-ceremony",
		},
		{
			Kind: KindPrepareCards, Title: "Prepare the new cards",
			Does:    "You set a PIN of your own on each new card with the tool of its maker. ritueel refuses a card that still has the factory PIN.",
			After:   "Each new card has a PIN that only you know.",
			Stopped: "Look at the card with the tool of its maker, and set the PIN that is still the factory one.",
			Learn:   "guides/prepare-a-root-card",
		},
		{
			Kind: KindPrepareCloud, Title: "Prepare the cloud account",
			Does:    "You make an account that runs nothing else, and the roles that may make a key and that may sign with it.",
			After:   "One role can make the keys, another one can sign, and nobody else can do either.",
			Stopped: "Go on where you stopped. No key exists yet.",
			Learn:   "guides/prepare-the-cloud-root",
		},
		{
			Kind: KindFinishOwnKeys, Title: "Finish your own keys first",
			Does:    "You bring both cards into your personal bundle and make your own two main keys on them. The company uses another part of the same cards. In a rehearsal your personal bundle is a test bundle too.",
			After:   "Your personal bundle knows both cards, and nothing in it is waiting.",
			Stopped: "Go back to the list of your personal bundle and finish it.",
			Learn:   "guides/company-root-on-two-cards",
		},
		{
			Kind: KindWriteWanted, Title: "Write what you want",
			Does:    "You write the wanted files: one for each new card with its serial number, one for each new daily key, and the entries of the keys in the root file.",
			After:   "The wanted files say which keys you want and on which cards. No key has changed.",
			Stopped: "Run ritueel apply with --plan-only. It names the file that it cannot read, and changes nothing.",
			Learn:   "reference/bundle",
		},
		{
			Kind: KindAdoptRootCard, Title: "Prepare a root card",
			Does:    "ritueel gives the card a random PUK and a random management key, and seals both in the bundle with a passphrase that you choose.",
			After:   "Only this bundle, with that passphrase, can put a key on the card. The card has no main key yet.",
			Stopped: closeAndApply + " It goes on with the same sealed file, so keep its passphrase.",
			Learn:   "reference/cards",
		},
		{
			Kind: KindMakeMainKeys, Title: "Make the two main keys",
			Does:    "Each of the two cards makes a main key of its own. One is the key to publish, and it signs for the other one, its standby. Your old key, if you have one, signs for both.",
			After:   "You have two main keys that never leave their cards, and a folder with the files that can end them.",
			Stopped: "Publish nothing from the stopped run. Unplug the cards, run ritueel status and then ritueel close. Then run the step again with an empty folder. It names the keys that were left on the cards, and deletes them when you confirm.",
			Learn:   "guides/main-keys-on-cards",
		},
		{
			Kind: KindMakeStandby, Title: "Make a new standby key",
			Does:    "The new root card makes a main key of its own, and the published key signs for it.",
			After:   "A second main key stands ready again, for the day when a root card is lost.",
			Stopped: "Publish nothing from the stopped run. Unplug the cards, run ritueel status and then ritueel close. Then run the step again with an empty folder. It names the key that was left on the new card, and deletes it when you confirm.",
			Learn:   "guides/main-keys-on-cards",
		},
		{
			Kind: KindMakeCloudKeys, Title: "Make the cloud keys",
			Does:    "The cloud key service makes the main keys, or takes over the ones that you name. ritueel checks who may use them.",
			After:   "The main keys exist in the service, and they never leave it.",
			Stopped: closeAndApply,
			Learn:   "reference/kms-root",
		},
		{
			Kind: KindMakeTestRoot, Title: "Make the test root",
			Does:    "ritueel makes two root keys in files and marks them TEST ONLY. No card is needed.",
			After:   "The bundle has a root for practice. It can never become a real one.",
			Stopped: "Run ritueel close with the name of the stopped run. Then run the step again with a new, empty key folder.",
			Learn:   "learn/a-key-in-a-file",
		},
		{
			Kind: KindKeepRevocationFiles, Title: "Keep the revocation files",
			Does:    "You keep the files that can end a key in two places, apart from the cards and the bundle, and check both copies. Do not import these files into GnuPG.",
			After:   "You can end a key also when its card is gone. Whoever finds one of these files can end the key, but cannot sign with it.",
			Stopped: "Copy the files again. Keep the first ones until both copies are checked.",
			Learn:   "reference/revocation-material",
		},
		{
			Kind: KindSetUpDailyCard, Title: "Set up a daily card",
			Does:    "ritueel gives the card a random Admin PIN, and seals it in the bundle with a passphrase that you choose. Your own PIN stays as it is.",
			After:   "Only this bundle, with that passphrase, can change the keys of the card. The card has no key yet.",
			Stopped: closeAndApply + setUpRefused,
			Learn:   "reference/cards",
		},
		{
			Kind: KindMakeDailyKeys, Title: "Make the daily keys",
			Does:    "The daily card makes a key to sign and a key to log in. The main key signs for both. A real main key in a file is used on an offline computer only.",
			After:   "The card can sign and log in for you. Its keys never leave it.",
			Stopped: closeAndApply + " A half-made key on the card is replaced." + setUpRefused,
			Learn:   "guides/main-keys-on-cards",
		},
		{
			Kind: KindMakeEncryptionKey, Title: "Make the mail key",
			Does:    "ritueel makes one key for encrypted mail and seals a backup of it in the bundle with a passphrase that you choose. The main key signs for it. A real main key in a file is used on an offline computer only.",
			After:   "The mail key stands in its backup. No card can read mail with it yet.",
			Stopped: closeAndApply + " It may go on with the same backup, so keep its passphrase.",
			Learn:   "reference/personal-openpgp",
		},
		{
			Kind: KindLoadEncryptionKey, Title: "Load the mail key",
			Does:    "ritueel opens the backup of the mail key and copies the key to the daily card. No main key is needed.",
			After:   "This card can read your encrypted mail.",
			Stopped: closeAndApply + setUpRefused,
			Learn:   "reference/personal-openpgp",
		},
		{
			Kind: KindAskCardSecrets, Title: "Ask for the card secrets",
			Does:    "ritueel writes one request for each card into the bundle of the company. No card is needed.",
			After:   "Each card has a request that your personal bundle can answer.",
			Stopped: "Run ritueel apply again. A request that stands is not written a second time.",
			Learn:   "guides/company-root-on-two-cards",
		},
		{
			Kind: KindAnswerCardSecrets, Title: "Answer for one card",
			Does:    "You copy the request folder of the card into your personal bundle and run ritueel apply there. ritueel seals the secrets of the card again with a hand-over passphrase that you choose. You copy the answer back. No card is needed.",
			After:   "The bundle of the company can open the secrets of this card once.",
			Stopped: "Run ritueel close in your personal bundle with the name of the stopped run. If it left an answer file, delete that file. Then run the step again.",
			Learn:   "guides/company-root-on-two-cards",
		},
		{
			Kind: KindMakeCompanyKeys, Title: "Make the company keys",
			Does:    "Each of the two cards makes the root keys of the company. If you asked for recovery keys, you write each one on paper, twice. Both keys sign the root list.",
			After:   "The company has two root keys that never leave their cards, a root list, and a folder with the files that can end the keys.",
			Stopped: "Publish nothing from the stopped run, and destroy the papers that you wrote in it. Unplug the cards, run ritueel status and then ritueel close. Then run the step again with an empty folder. The answers for the cards still serve.",
			Learn:   "guides/company-root-on-two-cards",
		},
		{
			Kind: KindDeleteAnswers, Title: "Delete the answer files",
			Does:    "You delete the answer files with the ending age in the request folders of the company bundle.",
			After:   "The card secrets stand only in the sealed files of the two bundles.",
			Stopped: "Look into the request folder of each card, and delete the answer that is still there.",
			Learn:   "guides/company-root-on-two-cards",
		},
		{
			Kind: KindRenew, Title: "Sign for another year",
			Does:    "The main key signs again what ends soon. No key is made and none is replaced. ritueel status says from which day this is possible, and which card signs.",
			After:   "Everything that was due stands for another year. A standby key has a visit of its own, about 24 months after it was made.",
			Stopped: closeAndApply + " It makes a new plan and asks for every touch again. Publish nothing from the stopped run.",
			Learn:   "guides/re-sign-yearly",
		},
		{
			Kind: KindFetchRevocationFile, Title: "Fetch the revocation file",
			Does:    "You take the file that ends the lost key as compromised from one of the two places where you keep it. Use that one also when the card was lost safely.",
			After:   "You have the file at hand. The lost card is not needed.",
			Stopped: "Take the file from the other place.",
			Learn:   "guides/lost-root-card",
		},
		{
			Kind: KindRevokeDailyCard, Title: "Revoke the lost daily card",
			Does:    "The main key ends the keys to sign and to log in of the lost card. The mail key is not ended: whoever has the card and its PIN can read the mail sent so far.",
			After:   "The keys of the lost card are ended in your certificate. Others see it when you publish.",
			Stopped: closeAndApply,
			Learn:   "guides/main-keys-on-cards",
		},
		{
			Kind: KindRevokeMainKey, Title: "Revoke the lost main key",
			Does:    "ritueel puts the revocation file into the certificate of the lost key. No card is needed, and nothing is signed.",
			After:   "The lost key is ended. If it was the published one, its standby is the published key now, and it has no daily keys yet.",
			Stopped: "Run ritueel status. If it does not show the key as revoked, run the step again.",
			Learn:   "guides/lost-root-card",
		},
		{
			Kind: KindRevokeCompanyKey, Title: "Revoke the lost company key",
			Does:    "The card that is left signs a new root list without the lost root key. The stored files of the lost key prove that it may leave the list.",
			After:   "Whoever reads the new root list no longer trusts the lost key.",
			Stopped: closeAndApply,
			Learn:   "guides/lost-root-card",
		},
		{
			Kind: KindReplaceCompanyKey, Title: "Make a new company key",
			Does:    "The new card makes a root key of its own, and the key that is left signs for it. Both sign the new root list.",
			After:   "The company has two root keys again.",
			Stopped: closeAndApply + " Publish nothing from the stopped run.",
			Learn:   "guides/lost-root-card",
		},
		{
			Kind: KindCheckResult, Title: "Check the result",
			Does:    "You run ritueel check history and ritueel status, and compare the fingerprints with the plan on a second device. Then you copy the bundle to another disk.",
			After:   "The history has no finding, nothing is waiting, and a copy of the bundle exists.",
			Stopped: "Read what the check names, and go back to that step. Publish nothing before the check passes.",
			Learn:   "guides/after-a-ceremony",
		},
		{
			Kind: KindPublish, Title: "Publish the new files",
			Does:    "You publish the public files of the newest folder in trust, where others look for them. ritueel sends nothing by itself.",
			After:   "Others can see which keys count now. What is published cannot be taken back.",
			Stopped: "Publish the same files again. It does no harm.",
			Learn:   "guides/after-a-ceremony",
		},
		{
			Kind: KindStoreCards, Title: "Store the root cards apart",
			Does:    "You take the two root cards to two different places, with a paper copy of each recovery key if you have them. The revocation files stay away from both.",
			After:   "One loss cannot take both root cards.",
			Stopped: "Move the second card. As long as both lie in one place, one loss takes both.",
			Learn:   "guides/main-keys-on-cards",
		},
	}
}

// TextOf returns the words of the kind of step, and false when there is no such kind.
func TextOf(kind Kind) (StepText, bool) {
	for _, t := range Texts() {
		if t.Kind == kind {
			return t, true
		}
	}
	return StepText{}, false
}
