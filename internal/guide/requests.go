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
	// Text says what to do, in plain sentences.
	Text string `json:"text"`
	// Type are the commands to type, one in each line. Words in capitals are for the person to fill in. It is empty where ritueel knows no command.
	Type []string `json:"type,omitempty"`
}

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
	AskAllowedNames QuestionID = "allowed_names"
	AskUse          QuestionID = "use"
)

// TypeNameList is a list of names that a certificate may be for.
const TypeNameList QuestionType = "name-list"

func limitQuestions() []Question {
	return []Question{
		{ID: AskAllowedNames, Type: TypeNameList, Text: "Which names may it sign for?"},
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
			Get: Instruction{
				Text: "Ask sluis for a request, with the options that its guide names. It writes two files and shows a fingerprint.",
				Type: []string{"sluis key request"},
			},
			Install: Instruction{
				Text: "Give the answer files to sluis, with the options that its guide names.",
				Type: []string{"sluis key install"},
			},
			Have: "I have the files", Mark: NotTried,
		},
		plain(RequestOpenBao, "OpenBao",
			Instruction{
				Text: "Have OpenBao make the key of its intermediate and save the request as a file. Choose the key type P-384.",
				Type: []string{`bao write -field=csr pki/intermediate/generate/internal common_name="NAME" key_type=ec key_bits=384 >request.csr.pem`},
			},
			Instruction{
				Text: "Give the certificate back to the same OpenBao.",
				Type: []string{"bao write pki/intermediate/set-signed certificate=@answer.cert.pem"},
			}),
		plain(RequestCertManager, "cert-manager",
			Instruction{Text: "Have cert-manager make a request for a certificate authority with a P-384 key, and save the request of its CertificateRequest as a file."},
			Instruction{Text: "Give the certificate to the issuer of cert-manager that holds the key of this request."}),
	}
}
