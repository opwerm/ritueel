package guide

// The kinds of step of what the screens show and the engine cannot do yet, and of a few steps of the person around them.
const (
	KindCheckCloud       Kind = "check-cloud-account"
	KindNameProject      Kind = "name-project"
	KindMakeCloudKey     Kind = "make-cloud-key"
	KindMakeFileKey      Kind = "make-file-key"
	KindSaveKeyFile      Kind = "save-key-file"
	KindMakeSigningKey   Kind = "make-signing-key"
	KindBindSigningKey   Kind = "bind-signing-key"
	KindUseSigningKey    Kind = "use-signing-key"
	KindTakeRoot         Kind = "take-root-certificate"
	KindRenewElsewhere   Kind = "renew-without-card"
	KindSignWithOld      Kind = "sign-with-old-key"
	KindEndOldKey        Kind = "end-old-key"
	KindSendPublicKey    Kind = "send-public-key"
	KindEndRootKey       Kind = "end-root-key"
	KindEndSigningKey    Kind = "end-signing-key"
	KindGetRequest       Kind = "get-request-file"
	KindCompareRequest   Kind = "compare-fingerprint"
	KindSetLimits        Kind = "set-limits"
	KindSignIntermediate Kind = "sign-intermediate"
	KindInstallAnswer    Kind = "install-answer"
)

// startAgain is what to do when a step stopped that left nothing behind.
const startAgain = "Start the step again. Publish nothing from the stopped run."

// endCloudRun is what comes first when a step with a key in a cloud key service stopped.
const endCloudRun = "Publish nothing from the stopped run. Run ritueel status, which names that run, then ritueel close with that name."

func screenTexts() []StepText {
	return []StepText{
		{
			Kind: KindCheckCloud, Title: "Check your cloud account",
			Does:    "You sign in to your cloud account and look at the roles that may make a key and sign with it. ritueel makes no account and no roles, and does not read the rules of a role.",
			After:   "You know that this is the right account, and who may use the key.",
			Stopped: "Look again. No key is made before you go on.",
			Learn:   "reference/kms-root",
		},
		{
			Kind: KindNameProject, Title: "Name your project",
			Does:    "You give the name of the project and an address for releases. Both are signed into the key.",
			After:   "The folder of the key stands. It holds no key yet.",
			Stopped: "Type them again. Nothing depends on them yet.",
			Learn:   "guides/openpgp-sign-releases",
		},
		{
			Kind: KindMakeCloudKey, Title: "Make the key in the cloud",
			Does:    "The cloud key service makes the key itself, and the key never leaves it.",
			After:   "The key exists in the service.",
			Stopped: endCloudRun + " It names each key that the run left in your account. End those keys with the deletion role. Then run the step again with an empty folder for the revocation files.",
			Learn:   "reference/kms-root",
		},
		{
			Kind: KindMakeFileKey, Title: "Make a key in a file",
			Does:    "ritueel makes the key and locks the file with your passphrase. A file can be copied without a trace, so whoever controls this computer while the file is open can copy the key.",
			After:   "A locked file holds the key.",
			Stopped: startAgain,
			Learn:   "reference/software-store",
		},
		{
			Kind: KindSaveKeyFile, Title: "Save the file in two places",
			Does:    "You copy the locked file to two places, for example two USB sticks, and check both copies.",
			After:   "The key exists twice, apart from this computer.",
			Stopped: "Copy the file again. Keep the first one until both copies are checked.",
			Learn:   "reference/software-store",
		},
		{
			Kind: KindMakeSigningKey, Title: "Make the signing key",
			Does:    "The signing key is made where it is used, and it only signs.",
			After:   "The signing key exists.",
			Stopped: startAgain,
			Learn:   "guides/openpgp-sign-releases",
		},
		{
			Kind: KindBindSigningKey, Title: "Sign for the signing key",
			Does:    "Your main key signs for the signing key, so that whoever trusts your main key can trust it.",
			After:   "The signing key counts as yours.",
			Stopped: startAgain,
			Learn:   "guides/openpgp-sign-releases",
		},
		{
			Kind: KindUseSigningKey, Title: "Use the signing key",
			Does:    "You put the address of the key, the signing program and the public key file into your release or workflow.",
			After:   "Your releases can be checked.",
			Stopped: "Look at the workflow again. Your key is unchanged.",
			Learn:   "guides/openpgp-sign-releases",
		},
		{
			Kind: KindTakeRoot, Title: "Take your root certificate",
			Does:    "You save the root certificate file and give it to every machine that must trust your root.",
			After:   "The file is where you want it.",
			Stopped: "Save the file again. Your root keys are unchanged.",
			Learn:   "guides/after-a-ceremony",
		},
		{
			Kind: KindRenewElsewhere, Title: "Sign for one more year",
			Does:    "The key signs again what ends soon. No key is made and none is replaced.",
			After:   "What was due stands for another year.",
			Stopped: endCloudRun + " Then run the step again. It makes a new plan and no new key.",
			Learn:   "guides/re-sign-yearly",
		},
		{
			Kind: KindSignWithOld, Title: "Old key signs the new one",
			Does:    "The key that you have signs for the new key, so that others can follow from the old one to the new one.",
			After:   "The new key is tied to the old one. Both count.",
			Stopped: startAgain,
			Learn:   "guides/rotate-a-key",
		},
		{
			Kind: KindEndOldKey, Title: "End the old key",
			Does:    "You choose the day on which the old key counts no more. ritueel proposes none. You type the name to say yes. For a root key you write the day in ritueel.yaml when the new key is made. After that day every root card signs a list without the old key, once each service has a certificate from another root key.",
			After:   "The old key ends on that day. This cannot be taken back once it is published.",
			Stopped: "Choose the day again. Until the end is published, the old key counts. For a root key, run ritueel status and then ritueel close, and run the step again.",
			Learn:   "guides/revoke-a-key",
		},
		{
			Kind: KindSendPublicKey, Title: "Send your public key",
			Does:    "You tick the servers on your list and say yes once, to every server with a tick. A server that is not on the list is added first. What is sent can never be taken back.",
			After:   "Each server that answered has your public key.",
			Stopped: "Look at each server again, and send once more where the key is missing.",
			Learn:   "guides/after-a-ceremony",
		},
		{
			Kind: KindEndRootKey, Title: "End the lost root key",
			Does:    "The other root key takes the lost one off the root list.",
			After:   "Whoever reads the new list no longer trusts the lost key.",
			Stopped: startAgain,
			Learn:   "guides/lost-root-card",
		},
		{
			Kind: KindEndSigningKey, Title: "End the lost signing key",
			Does:    "Your main key ends the signing key as stolen. Others then distrust every release that it signed, also your good ones.",
			After:   "The signing key counts no more. Sign again each release that people still use, and tell them to fetch it.",
			Stopped: startAgain,
			Learn:   "guides/revoke-a-key",
		},
		{
			Kind: KindGetRequest, Title: "Get the request file",
			Does:    "The service makes its own key and writes a request. You bring the request to ritueel. ritueel never makes the key of a service. To renew an intermediate that ritueel signed, ask for a request for the same key.",
			After:   "You have the request.",
			Stopped: "Ask the service for the request again.",
			Learn:   "reference/hand-off-contract",
		},
		{
			Kind: KindCompareRequest, Title: "Compare the fingerprint",
			Does:    "You compare the fingerprint of the request with the one that the service shows, before the root signs. For a plain request the plan also has the key identifier that some services show instead.",
			After:   "You know that the request is the one of your service.",
			Stopped: "Do not sign. Get a new request from the service and compare again.",
			Learn:   "reference/hand-off-contract",
		},
		{
			Kind: KindSetLimits, Title: "Set its limits",
			Does:    "You set which names the intermediate may sign for, and servers, clients or both. ritueel writes them into the certificate, and refuses a request that holds other limits. On the command line you write them in the wanted file of the service, which also allows a request without a proof. ritueel cannot check where this key lives.",
			After:   "The certificate to be signed has your limits.",
			Stopped: "Set the limits again. Nothing is signed yet.",
			Learn:   "reference/hand-off-contract",
		},
		{
			Kind: KindSignIntermediate, Title: "Sign the intermediate",
			Does:    "You read the plan and say yes. One root key signs the request.",
			After:   "You have what goes back to the service.",
			Stopped: "Publish nothing from the stopped run. With the key in the cloud, run ritueel status, which names that run, then ritueel close with that name. Then start the step again.",
			Learn:   "reference/hand-off-contract",
		},
		{
			Kind: KindInstallAnswer, Title: "Install the answer",
			Does:    "You bring the answer back to the service and install it there. Where the service needs your root certificate, take it from the files of your root.",
			After:   "The service can make its own certificates.",
			Stopped: "Install the answer again. The root signs nothing new for that.",
			Learn:   "reference/hand-off-contract",
		},
	}
}
