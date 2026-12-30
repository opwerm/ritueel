package guide

// RequestID is the program that makes the request for an intermediate.
type RequestID string

// The programs.
const (
	RequestSluis       RequestID = "sluis"
	RequestOpenBao     RequestID = "openbao"
	RequestCertManager RequestID = "cert-manager"
)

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
	plain := func(id RequestID, title string, get, install Instruction) Request {
		return Request{
			ID: id, Title: title, Summary: "One plain request file.", Files: []string{"request.csr.pem"}, Answer: []string{"answer.cert.pem"},
			Get: get, Install: install, Have: "I have the file", Limits: true, Asks: limitQuestions(), Note: Plain, Mark: NotTried,
		}
	}
	return []Request{
		{
			ID: RequestSluis, Title: "sluis", Summary: "Two files, the request and its proof.",
			Files: []string{"request.csr.pem", "request.proof.json"}, Answer: []string{"answer.cert.pem", "answer.result.json"},
			// The options are those of its command line, read on 2026-12-30. The files are named after the boundary.
			Get: Instruction{
				Text: "On the machine of the service, type this command. " +
					"sluis makes the key when there is none yet, and keeps it. It writes two files into the folder requests: the request, and the proof of where the key lives. " +
					"It also shows the fingerprint of the key: write it down, because you compare it here before the root signs. " +
					"Bring both files to this computer.",
				Type: []string{"sluis key request --boundary BOUNDARY --dns-zone ZONE --out requests"},
			},
			Install: Instruction{
				Text: "Bring the two answer files to the machine of the service, into a folder with the name answers. " +
					"Bring your root certificate too, as the file root-certificate.pem. " +
					"On that machine, type this command. " +
					"sluis checks the answer and installs the certificate. See it with this command.",
				Type: []string{
					"sluis key install --boundary BOUNDARY --requests requests --ca-bundle root-certificate.pem answers",
					"sluis key status --boundary BOUNDARY",
				},
			},
			Have: "I have the two files", Mark: NotTried,
		},
		plain(RequestOpenBao, "OpenBao",
			Instruction{
				Text: "OpenBao makes the key and the request of the intermediate with this command. " +
					"In it, pki is the place of the intermediate in OpenBao: yours may have another name. " +
					"The two options at its end ask for a key of the type P-384, because ritueel refuses another type. " +
					"The key stays in OpenBao, and the request is saved as the file request.csr.pem. " +
					"Bring this file to this computer.",
				Type: []string{`bao write -field=csr pki/intermediate/generate/internal common_name="NAME" key_type=ec key_bits=384 >request.csr.pem`},
			},
			Instruction{
				Text: "Bring the answer file to the machine where you use OpenBao. " +
					"Give it to the same OpenBao with this command. " +
					"The answer holds the certificate alone. Whether OpenBao wants your root certificate in the same file is still to be checked.",
				Type: []string{"bao write pki/intermediate/set-signed certificate=@answer.cert.pem"},
			}),
		// Its CA issuer reads a key and a certificate from a secret. Its documentation names no command that writes a request for a root outside the cluster.
		plain(RequestCertManager, "cert-manager",
			Instruction{
				Text: "cert-manager takes an intermediate as a Kubernetes secret, with a certificate and its key. " +
					"Make a key of the type P-384 and a plain request for it, a file of the kind .csr.pem, with the tool that your team uses for keys. " +
					"The documentation of cert-manager names no command for this: which one to use is still to be checked. " +
					"Keep the key where it was made, and bring only the request file to this computer.",
			},
			Instruction{
				Text: "Put the answer and the key of the intermediate into a Kubernetes secret, in the namespace of your Issuer: the certificate as tls.crt, the key as tls.key. " +
					"In tls.crt the intermediate comes first, and your root certificate may follow it. " +
					"Name that secret in your Issuer, under spec.ca.secretName. " +
					"A ClusterIssuer reads the secret from the namespace cert-manager, unless yours is set up otherwise. " +
					"See that the Issuer is ready with this command. " +
					"cert-manager does not renew this certificate by itself: in about a year you bring a new request to ritueel.",
				Type: []string{"kubectl get issuers NAME -n NAMESPACE -o wide"},
			}),
	}
}
