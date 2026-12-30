// Package servertest is a made-up world of key servers in memory, for the tests of publishing. It is a [publish.Network], so
// a test with it reaches nothing outside its own process.
//
// It answers as the published interfaces of the servers say. It is not a proof of what a real server does: none was asked.
//
// Only tests import it. It panics at its start in a program that is not a test binary.
package servertest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/publish"
)

func init() {
	if !testing.Testing() {
		panic("servertest: this package is for tests only")
	}
}

// ErrDown is the answer of a server that is not there.
var ErrDown = errors.New("servertest: the server is down")

// World is the servers by their names. A name that is not in it is down.
type World struct {
	mu      sync.Mutex
	servers map[string]*Server
	asked   []publish.Request
}

// Server is one server.
type Server struct {
	// Keys are the keys that it has, by the fingerprint in small letters, as packets.
	Keys map[string][]byte
	// Confirmed are the addresses that a server that mails them shows.
	Confirmed map[string]bool
	// Mails are the addresses that it was asked to mail.
	Mails []string
	// Lists are the public lists of GitHub, by user name: the packets of each key.
	Lists map[string][][]byte
	// Answer, when it is set, answers in the place of the server. It gives nil, nil to let the server answer.
	Answer func(r publish.Request) (*publish.Response, error)
	// Forgets is a server that says that it took a key and goes on showing what it had.
	Forgets bool
}

// New makes a world with the servers named.
func New(names ...string) *World {
	w := &World{servers: map[string]*Server{}}
	for _, n := range names {
		w.servers[n] = &Server{Keys: map[string][]byte{}, Confirmed: map[string]bool{}, Lists: map[string][][]byte{}}
	}
	return w
}

// At is the server with the name.
func (w *World) At(name string) *Server { return w.servers[name] }

// Down takes a server away.
func (w *World) Down(name string) { delete(w.servers, name) }

// Asked are the questions so far, each as "GET host/path" or "POST host/path".
func (w *World) Asked() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, r := range w.asked {
		verb := "GET "
		if r.Body != nil {
			verb = "POST "
		}
		out = append(out, verb+r.Host+r.Path)
	}
	return out
}

// Sent are the questions that sent something.
func (w *World) Sent() []string {
	return slices.DeleteFunc(w.Asked(), func(q string) bool { return !strings.HasPrefix(q, "POST ") })
}

// Put gives the server the key in the packets.
func (s *Server) Put(cert []byte) {
	k, err := openpgp.ReadPublicCopy(cert)
	if err != nil {
		panic(err)
	}
	s.Keys[k.Fingerprint] = bytes.Clone(cert)
}

// Do answers a question.
func (w *World) Do(ctx context.Context, r publish.Request) (*publish.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, r)
	s := w.servers[r.Host]
	if s == nil {
		return nil, ErrDown
	}
	if s.Answer != nil {
		if a, err := s.Answer(r); a != nil || err != nil {
			return a, err
		}
	}
	a := s.answer(r)
	if int64(len(a.Body)) > r.MaxBytes {
		return nil, errors.New("servertest: too long")
	}
	return a, nil
}

func (s *Server) answer(r publish.Request) *publish.Response {
	post := r.Body != nil
	switch {
	case r.Path == "/pks/lookup" && !post:
		q, _ := url.ParseQuery(r.Query)
		return s.show(strings.TrimPrefix(q.Get("search"), "0x"), false)
	case strings.HasPrefix(r.Path, "/vks/v1/by-fingerprint/") && !post:
		return s.show(strings.TrimPrefix(r.Path, "/vks/v1/by-fingerprint/"), true)
	case r.Path == "/pks/add" && post:
		q, _ := url.ParseQuery(string(r.Body))
		if _, _, ok := s.take(q.Get("keytext")); !ok {
			return Text(400, "that is no key")
		}
		return Text(200, "taken")
	case r.Path == "/vks/v1/upload" && post:
		return s.upload(r.Body)
	case r.Path == "/vks/v1/request-verify" && post:
		var q struct{ Addresses []string }
		_ = json.Unmarshal(r.Body, &q)
		s.Mails = append(s.Mails, q.Addresses...)
		return JSON(200, map[string]any{})
	case r.Host == publish.GitHub && !post:
		list, ok := s.Lists[strings.TrimSuffix(strings.TrimPrefix(r.Path, "/"), ".gpg")]
		if !ok {
			return Text(404, "Not Found")
		}
		return &publish.Response{Status: 200, ContentType: "text/plain", Body: Armour(list...)}
	}
	return Text(404, "404 page not found")
}

func (s *Server) show(fingerprint string, mails bool) *publish.Response {
	cert, ok := s.Keys[strings.ToLower(fingerprint)]
	if !ok {
		return Text(404, "Not Found")
	}
	if mails {
		cert = s.shown(cert)
	}
	return &publish.Response{Status: 200, ContentType: "application/pgp-keys", Body: Armour(cert)}
}

// take keeps a key that was sent.
func (s *Server) take(text string) (fingerprint string, cert []byte, ok bool) {
	b, err := armor.Decode(strings.NewReader(text))
	if err != nil {
		return "", nil, false
	}
	cert, err = io.ReadAll(b.Body)
	if err != nil {
		return "", nil, false
	}
	r := packet.NewOpaqueReader(bytes.NewReader(cert))
	first, err := r.Next()
	if err != nil {
		return "", nil, false
	}
	p, err := first.Parse()
	pk, isKey := p.(*packet.PublicKey)
	if err != nil || !isKey {
		return "", nil, false
	}
	fingerprint = hex.EncodeToString(pk.Fingerprint)
	if !s.Forgets {
		s.Keys[fingerprint] = cert
	}
	return fingerprint, cert, true
}

func (s *Server) upload(body []byte) *publish.Response {
	var q struct{ Keytext string }
	if json.Unmarshal(body, &q) != nil {
		return JSON(400, map[string]any{"error": "that is no question"})
	}
	fp, cert, ok := s.take(q.Keytext)
	if !ok {
		return JSON(400, map[string]any{"error": "that is no key"})
	}
	status := map[string]string{}
	eachUserID(cert, func(text string, _ []byte) {
		if a := address(text); a != "" {
			status[a] = "unpublished"
			if s.Confirmed[a] {
				status[a] = "published"
			}
		}
	})
	return JSON(200, map[string]any{"token": "a-token-of-the-test", "key_fpr": strings.ToUpper(fp), "status": status})
}

// shown is a key without the user IDs that nobody confirmed.
func (s *Server) shown(cert []byte) []byte {
	var out []byte
	hide := false
	each(cert, func(tag uint8, body, raw []byte) {
		if tag != 2 { // a signature belongs to the part before it
			hide = tag == 13 && !s.Confirmed[address(string(body))]
		}
		if !hide {
			out = append(out, raw...)
		}
	})
	return out
}

func eachUserID(cert []byte, f func(text string, raw []byte)) {
	each(cert, func(tag uint8, body, raw []byte) {
		if tag == 13 {
			f(string(body), raw)
		}
	})
}

func each(cert []byte, f func(tag uint8, body, raw []byte)) {
	r := packet.NewOpaqueReader(bytes.NewReader(cert))
	for {
		p, err := r.Next()
		if err != nil {
			return
		}
		var raw bytes.Buffer
		if err := p.Serialize(&raw); err != nil {
			panic(err)
		}
		f(p.Tag, p.Contents, raw.Bytes())
	}
}

func address(userID string) string {
	_, a, _ := strings.Cut(strings.TrimSuffix(userID, ">"), "<")
	return a
}

// Armour is one block with the keys.
func Armour(certs ...[]byte) []byte {
	var out bytes.Buffer
	w, err := armor.Encode(&out, "PGP PUBLIC KEY BLOCK", nil)
	if err != nil {
		panic(err)
	}
	for _, c := range certs {
		if _, err := w.Write(c); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	out.WriteByte('\n')
	return out.Bytes()
}

// Text is an answer in plain text.
func Text(status int, body string) *publish.Response {
	return &publish.Response{Status: status, ContentType: "text/plain; charset=utf-8", Body: []byte(body)}
}

// JSON is an answer in JSON.
func JSON(status int, body any) *publish.Response {
	b, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return &publish.Response{Status: status, ContentType: "application/json", Body: b}
}
