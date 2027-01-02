package guide

import "strings"

// RequestID is the program that makes the request for an intermediate.
type RequestID string

// The programs.
const (
	RequestSluis       RequestID = "sluis"
	RequestOpenBao     RequestID = "openbao"
	RequestCertManager RequestID = "cert-manager"
)

// sluisDigits is how many digits of the SHA-256 of its request sluis ends the name of a request with.
const sluisDigits = 8

// CutSluisName cuts the name that sluis gives a request, <boundary>-<host name>-<digits>, at its last hyphen. The digits are the first 8 of the
// SHA-256 of the DER of the request, and ok says whether the name ends in 8 lower-case hexadecimal digits. Whether they fit the request is for the
// caller to see.
func CutSluisName(name string) (before, digits string, ok bool) {
	i := strings.LastIndexByte(name, '-')
	if i < 0 || len(name)-i-1 != sluisDigits || strings.Trim(name[i+1:], "0123456789abcdef") != "" {
		return "", "", false
	}
	return name[:i], name[i+1:], true
}

// NotTried is the mark of a way with a program that was not tried with the real program.
const NotTried = "not tried yet"

// Plain is what ritueel says about a request that carries no proof of where its key lives.
const Plain = "ritueel cannot check where this key lives."

// Instruction is what a person does in the other program. ritueel copies only on the page of the public key, so the app never copies a command: it is
// typed, saved as a file, or copied from the guide in the normal browser.
type Instruction struct {
	// Text says what to do, in plain sentences. The app shows each sentence as one step. A sentence with the words of ThisCommand takes the next line
	// of Type.
	Text string `json:"text"`
	// Type are the commands to type, one in each line. Words in capitals are for the person to fill in. It is empty where ritueel knows no command.
	Type []string `json:"type,omitempty"`
}

// ThisCommand marks the sentence of an Instruction that a command belongs to.
const ThisCommand = "this command"

// Request is how the request of one program comes to ritueel and how the answer goes back.
type Request struct {
	ID      RequestID `json:"id"`
	Title   string    `json:"title"`
	Summary string    `json:"summary"`
	// Files are the files of the request, and Answer is the file that goes back.
	Files  []string `json:"files"`
	Answer []string `json:"answer"`
	// Get says how to get the request, and Install how to install the answer.
	Get     Instruction `json:"get"`
	Install Instruction `json:"install"`
	// Have is the button with which the person says that the files are there.
	Have string `json:"have"`
	// Limits says that the person sets the names and the use in ritueel, because the request carries none that ritueel can rely on.
	Limits bool `json:"limits"`
	// Asks are the questions of the limits.
	Asks []Question `json:"asks,omitempty"`
	// Note is a sentence that ritueel says about such a request, or "".
	Note string `json:"note,omitempty"`
	// Mark says that nobody tried this with the real program.
	Mark string `json:"mark,omitempty"`
	// Tried names the version and the day of a run of these commands with the real program (record 0024, rule 15), or is "". The run is
	// tools/plainrequests/whole.sh: simulated cards and test keys, and no production system.
	Tried string `json:"tried,omitempty"`
}

// The questions of the limits of a plain request. Their answers are typed while the step runs, so no list depends on them.
const (
	AskAllowedNames  QuestionID = "allowed_names"
	AskAllowedRanges QuestionID = "allowed_ranges"
	AskUse           QuestionID = "use"
)

// TypeNameList is a list of names that a certificate may be for, and TypeRangeList a list of ranges of IP addresses in CIDR
// form, which may be empty.
const (
	TypeNameList  QuestionType = "name-list"
	TypeRangeList QuestionType = "range-list"
)

func limitQuestions() []Question {
	return []Question{
		{ID: AskAllowedNames, Type: TypeNameList, Text: "Which names may it sign for?"},
		{ID: AskAllowedRanges, Type: TypeRangeList, Text: "IP addresses it may sign for (a range)"},
		{ID: AskUse, Type: TypeChoice, Text: "Is it for servers, clients or both?", Choices: []Choice{
			{"servers", "Servers", "The certificates that it makes identify servers."},
			{"clients", "Clients", "The certificates that it makes identify clients."},
			{"both", "Both", "The certificates that it makes identify servers and clients."},
		}},
	}
}

// Requests returns the programs whose requests ritueel is meant to sign. The caller may change what it gets.
func Requests() []Request {
	plain := func(id RequestID, title, tried string, get, install Instruction) Request {
		return Request{
			ID: id, Title: title, Summary: "One plain request file.", Files: []string{"request.csr.pem"}, Answer: []string{"answer.cert.pem"},
			Get: get, Install: install, Have: "I have the file", Limits: true, Asks: limitQuestions(), Note: Plain, Tried: tried,
		}
	}
	return []Request{
		{
			ID: RequestSluis, Title: "sluis", Summary: "Two files, the request and its proof.",
			Files: []string{"request.csr.pem", "request.proof.json"}, Answer: []string{"answer.cert.pem", "answer.result.json"},
			// The options are those of its command line, read on 2027-01-02. Each request has a name of its own, which ends in digits of its
			// SHA-256 ([CutSluisName]), and the answer keeps that name.
			Get: Instruction{
				Text: "On the machine of the service, type this command. " +
					"sluis makes the key when there is none yet, and keeps it. It writes two files into the folder requests: the request, and the proof of where the key lives. " +
					"It also shows the fingerprint of the key: write it down, because you compare it here before the root signs. " +
					"Bring both files to this computer.",
				Type: []string{"sluis key request --boundary BOUNDARY --dns-zone ZONE --out requests"},
			},
			Install: Instruction{
				Text: "Bring the two answer files to the machine of the service, into a folder with the name answers. " +
					"From the folder of your root, take the newest folder under trust, and bring its files ca-bundle.pem, root-list.json and root-list.jws too. " +
					"ROOTKEY is the pin of a root key, the long value that root-list.json gives for each of its roots: give the option --root-pin once for each. " +
					"The first pins must reach the machine by a way that you trust, not only together with these files. " +
					"On that machine, type this command. " +
					"sluis checks the answer and installs the certificate. See it with this command.",
				Type: []string{
					"sluis key install --boundary BOUNDARY --requests requests --ca-bundle ca-bundle.pem --root-list root-list.json --root-pin ROOTKEY answers",
					"sluis key status --boundary BOUNDARY",
				},
			},
			Have: "I have the two files", Mark: NotTried,
		},
		plain(RequestOpenBao, "OpenBao", "Tried with OpenBao 2.7.3 on 30 December 2026, with test keys and simulated cards.",
			Instruction{
				Text: "OpenBao makes the key and the request of the intermediate. " +
					"In the commands, pki is the place of the intermediate in OpenBao: yours may have another name. " +
					"If OpenBao has no such place yet, make it with this command. " +
					"Then make the key and the request with this command. " +
					"NAME is the name of the intermediate, and KEYNAME is a name for its key that is not in use there. " +
					"The two options at its end ask for a key of the type P-384, because ritueel refuses another type. " +
					"The key stays in OpenBao, and the request is saved as the file request.csr.pem. " +
					"Show the identifier of the key with this command, and write it down: you compare it here before the root signs. " +
					"Bring the request file to this computer.",
				Type: []string{
					"bao secrets enable pki",
					`bao write -field=csr pki/intermediate/generate/internal common_name="NAME" key_name=KEYNAME key_type=ec key_bits=384 >request.csr.pem`,
					"bao read -field=subject_key_id pki/key/KEYNAME",
				},
			},
			Instruction{
				Text: "Bring the answer file to the machine where you use OpenBao. " +
					"Give it to the same OpenBao with this command. " +
					"The answer alone is enough: OpenBao does not need your root certificate here. " +
					"If this place had an intermediate before, OpenBao goes on signing with the old one. " +
					"ISSUER is the identifier that the first command printed in the line of the imported issuers: make it the one that signs with this command. " +
					"Give your root certificate file to every machine that must trust these certificates.",
				Type: []string{
					"bao write pki/intermediate/set-signed certificate=@answer.cert.pem",
					"bao write pki/config/issuers default=ISSUER",
				},
			}),
		// The Certificate names an issuer that nothing serves, so its CertificateRequest waits for an answer from outside. The answer goes into its
		// status by a JSON patch: a merge patch would take the condition Approved away, which cert-manager's webhook refuses.
		plain(RequestCertManager, "cert-manager", "Tried with cert-manager 1.22.0 and Kubernetes 1.37.4 on 30 December 2026, with test keys and simulated cards. Its webhook did not run.",
			Instruction{
				Text: "cert-manager makes the key and the request of the intermediate in the cluster, and the key stays there. " +
					"NAME is the name of the intermediate, and NAMESPACE is the namespace of your Issuer. " +
					"Ask for a certificate from an issuer that nothing serves, with this command. " +
					"cert-manager then waits for an answer. " +
					"Save the request as the file request.csr.pem with this command. " +
					"Show the fingerprint of its key with this command, and write it down: you compare it here before the root signs. " +
					"Bring the request file to this computer.",
				Type: []string{
					`echo '{"apiVersion":"cert-manager.io/v1","kind":"Certificate","metadata":{"name":"NAME","namespace":"NAMESPACE"},"spec":{"isCA":true,"commonName":"NAME","secretName":"NAME","issuerRef":{"name":"outside","kind":"Issuer","group":"ritueel.id"},"privateKey":{"algorithm":"ECDSA","size":384,"rotationPolicy":"Never"}}}' | kubectl apply -f -`,
					`kubectl get certificaterequests -n NAMESPACE -o jsonpath="{.items[?(@.metadata.annotations.cert-manager\.io/certificate-name==\"NAME\")].spec.request}" | base64 -d >request.csr.pem`,
					"openssl req -in request.csr.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256",
				},
			},
			Instruction{
				Text: "Bring the answer file to the machine where you use kubectl. " +
					"Find the name of the waiting request with this command. " +
					"REQUEST is that name. Give it the answer with this command. " +
					"cert-manager puts the certificate and the key into the secret NAME. " +
					"Make an Issuer that reads this secret, with this command. ISSUER is its name. " +
					"See that the Issuer is ready with this command. " +
					"A ClusterIssuer reads the secret from the namespace cert-manager, unless yours is set up otherwise: then use that namespace in every step. " +
					"Give your root certificate file to every machine that must trust these certificates: the file ca.crt that cert-manager writes holds the intermediate, not your root. " +
					"cert-manager cannot renew this certificate by itself. " +
					"After about nine months it makes a new request for the same key and waits, while the old certificate goes on working. " +
					"Save that request as before and give it to ritueel in a folder of requests with a new name, such as NAME-2027: " +
					"ritueel sees the same key and renews the intermediate.",
				Type: []string{
					"kubectl get certificaterequests -n NAMESPACE",
					`kubectl patch certificaterequest REQUEST -n NAMESPACE --subresource=status --type=json -p '[{"op":"add","path":"/status/certificate","value":"'"$(base64 <answer.cert.pem | tr -d '\n')"'"},{"op":"add","path":"/status/conditions/-","value":{"type":"Ready","status":"True","reason":"Issued","message":"signed with ritueel"}}]'`,
					`echo '{"apiVersion":"cert-manager.io/v1","kind":"Issuer","metadata":{"name":"ISSUER","namespace":"NAMESPACE"},"spec":{"ca":{"secretName":"NAME"}}}' | kubectl apply -f -`,
					"kubectl get issuers ISSUER -n NAMESPACE -o wide",
				},
			}),
	}
}
