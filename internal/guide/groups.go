package guide

// GroupID is the name of a group of steps.
type GroupID string

// The groups. A list has at most five of them, and the steps of a group stand together.
const (
	GroupBefore       GroupID = "before"
	GroupStart        GroupID = "start"
	GroupLost         GroupID = "lost"
	GroupMain         GroupID = "main"
	GroupDaily        GroupID = "daily"
	GroupSigning      GroupID = "signing"
	GroupIntermediate GroupID = "intermediate"
	GroupEnd          GroupID = "end"
)

// Group is a heading over steps that belong together.
type Group struct {
	ID GroupID `json:"id"`
	// Title is at most six words, on one line.
	Title string `json:"title"`
}

// Groups returns every group. The order in a list is that of its steps. The caller may change what it gets.
func Groups() []Group {
	return []Group{
		{GroupBefore, "Before you begin"},
		{GroupStart, "The key that you start from"},
		{GroupLost, "The lost card"},
		{GroupMain, "The main keys or root keys"},
		{GroupDaily, "The day-to-day keys"},
		{GroupSigning, "The signing key"},
		{GroupIntermediate, "The intermediate"},
		{GroupEnd, "At the end"},
	}
}

// setGroups sets the group of every step: see [Step].
func setGroups(steps []Step) {
	var next GroupID
	for i := len(steps) - 1; i >= 0; i-- {
		if text, _ := TextOf(steps[i].Kind); text.Group != "" {
			next = text.Group
		}
		steps[i].Group = next
	}
	for i := range steps {
		if i > 0 && (steps[i].Kind == KindPublish || steps[i].Group == "") {
			steps[i].Group = steps[i-1].Group
		}
	}
}

// groupOf is the group of each kind that has one.
var groupOf = map[Kind]GroupID{
	KindRehearse:            GroupBefore,
	KindMakeTestKey:         GroupBefore,
	KindExportOldKey:        GroupBefore,
	KindStartBundle:         GroupBefore,
	KindNameProject:         GroupBefore,
	KindAdoptOldKey:         GroupStart,
	KindKeepKeyFolder:       GroupStart,
	KindFetchRevocationFile: GroupLost,
	KindRevokeDailyCard:     GroupLost,
	KindRevokeMainKey:       GroupLost,
	KindEndSigningKey:       GroupLost,
	KindEndRootKey:          GroupLost,
	KindAdoptRootCard:       GroupMain,
	KindMakeMainKeys:        GroupMain,
	KindMakeStandby:         GroupMain,
	KindMakeTestRoot:        GroupMain,
	KindKeepRevocationFiles: GroupMain,
	KindAskCardSecrets:      GroupMain,
	KindAnswerCardSecrets:   GroupMain,
	KindMakeCompanyKeys:     GroupMain,
	KindDeleteAnswers:       GroupMain,
	KindRenew:               GroupMain,
	KindRenewElsewhere:      GroupMain,
	KindMakeCloudKey:        GroupMain,
	KindMakeFileKey:         GroupMain,
	KindSaveKeyFile:         GroupMain,
	KindSignWithOld:         GroupMain,
	KindMakeRootKey:         GroupMain,
	KindSetUpDailyCard:      GroupDaily,
	KindMakeDailyKeys:       GroupDaily,
	KindMakeEncryptionKey:   GroupDaily,
	KindLoadEncryptionKey:   GroupDaily,
	KindMakeSigningKey:      GroupSigning,
	KindBindSigningKey:      GroupSigning,
	KindGetRequest:          GroupIntermediate,
	KindCompareRequest:      GroupIntermediate,
	KindSetLimits:           GroupIntermediate,
	KindSignIntermediate:    GroupIntermediate,
	KindInstallAnswer:       GroupIntermediate,
	KindCheckResult:         GroupEnd,
	KindStoreCards:          GroupEnd,
	KindTakeRoot:            GroupEnd,
	KindSendPublicKey:       GroupEnd,
	KindUseSigningKey:       GroupEnd,
	KindEndOldKey:           GroupEnd,
}

// What is safe after a stop, in sentences that more than one kind says.
const (
	noNewKey  = "No new key is in use, and nothing of this run is published."
	noChange  = "No key is made, changed or ended."
	noRenewal = "No key is made or replaced. What you published before stays as it is."
)

// safeOf says what is not lost when a step stopped. A step of the person has none.
var safeOf = map[Kind]string{
	KindAdoptOldKey:       "Your old key works as before, and the file that you exported is unchanged. Nothing of this run is published.",
	KindAdoptRootCard:     "No key was made on this card, and no other key is changed. Its new secrets are sealed in the folder before the card gets them.",
	KindMakeMainKeys:      "Your old key, if you have one, is unchanged. " + noNewKey,
	KindMakeStandby:       "Your published key and your day-to-day keys are unchanged. " + noNewKey,
	KindMakeTestRoot:      "This step works with test keys only. No real key was touched.",
	KindSetUpDailyCard:    "Your own PIN and every key are unchanged. The new Admin PIN is sealed in the folder before the card gets it.",
	KindMakeDailyKeys:     "Your main key and your other cards work as before. Nothing of this run is published.",
	KindMakeEncryptionKey: "Your main key and your cards work as before. Nothing of this run is published.",
	KindLoadEncryptionKey: "The mail key is safe in its backup. The keys to sign and to log in on this card are unchanged.",
	KindAskCardSecrets:    "No card was used, and no key was made.",
	KindAnswerCardSecrets: "The card was not used, and its secrets are unchanged.",
	KindMakeCompanyKeys:   noNewKey,
	KindRenew:             noRenewal,
	KindRevokeDailyCard:   "Your main key and your other cards work as before. Publish nothing from the stopped run.",
	KindRevokeMainKey:     "Your other main key and your files are unchanged.",
	KindRenewElsewhere:    noRenewal,
	KindMakeCloudKey:      noNewKey,
	KindMakeFileKey:       noNewKey,
	KindMakeRootKey:       "The other root key is unchanged. " + noNewKey,
	KindSignWithOld:       "The old key works as before. " + noNewKey,
	KindMakeSigningKey:    "Your main key is unchanged. " + noNewKey,
	KindBindSigningKey:    "Your main key is unchanged, and nothing of this run is published.",
	KindEndRootKey:        "Your other root key is unchanged. Nothing of this run is published.",
	KindEndSigningKey:     "Your main key is unchanged. Nothing of this run is published.",
	KindCompareRequest:    noChange,
	KindSetLimits:         noChange,
	KindSignIntermediate:  "Your root keys are unchanged, and the service keeps its key. Install nothing from the stopped run.",
	KindSendPublicKey:     noChange + " What a server has already got stays there.",
	KindEndOldKey:         "Your new key is unchanged. The old key counts until the end is published.",
}

// Texts returns the words of every kind of step. The caller may change what it gets.
func Texts() []StepText {
	texts := append(engineTexts(), screenTexts()...)
	for i := range texts {
		texts[i].Group, texts[i].Safe = groupOf[texts[i].Kind], safeOf[texts[i].Kind]
	}
	return texts
}
