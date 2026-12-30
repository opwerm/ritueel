package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/servertest"
)

// local is an https server on this computer that answers for the names given, and a client that reaches nothing else.
func local(t *testing.T, limit time.Duration, h http.Handler, names ...string) (*Client, *string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	form := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, form, form, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.Config.ErrorLog = nil
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	asked := new(string)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		*asked = addr
		return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
	}
	return newClient(dial, roots, nil, limit), asked
}

func TestTheClientOfATestBinaryReachesNothing(t *testing.T) {
	if r, err := New().Do(t.Context(), publish.Request{Host: "keys.example.org", Path: "/"}); r != nil || !errors.Is(err, errInTest) {
		t.Errorf("%v, %v", r, err)
	}
}

func TestAQuestionSaysNothingAboutThePerson(t *testing.T) {
	var got http.Header
	var method, target, body string
	c, asked := local(t, 10*time.Second, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, method, target, body = r.Header, r.Method, r.URL.String(), string(b)
		http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "no")
	}), "keys.example.org")
	for range 2 {
		r, err := c.Do(t.Context(), publish.Request{Host: "keys.example.org", Path: "/pks/lookup", Query: "a=b", MaxBytes: 10})
		if err != nil || r.Status != 404 || string(r.Body) != "no" || r.ContentType != "text/plain" {
			t.Fatalf("%+v, %v", r, err)
		}
		if method != "GET" || target != "/pks/lookup?a=b" || *asked != "keys.example.org:443" {
			t.Errorf("%s %s at %s", method, target, *asked)
		}
		if got.Get("User-Agent") != "ritueel" || got.Get("Cookie") != "" || got.Get("Referer") != "" || got.Get("Accept-Encoding") != "" {
			t.Errorf("%v", got)
		}
	}
	if _, err := c.Do(t.Context(), publish.Request{Host: "keys.example.org", Path: "/pks/add", Body: []byte("x=y"), ContentType: "text/x", MaxBytes: 10}); err != nil {
		t.Fatal(err)
	}
	if method != "POST" || body != "x=y" || got.Get("Content-Type") != "text/x" {
		t.Errorf("%s %q %v", method, body, got)
	}
}

func TestARedirectionIsNotFollowed(t *testing.T) {
	n := 0
	c, _ := local(t, 10*time.Second, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		http.Redirect(w, r, "https://other.example.org/", http.StatusFound)
	}), "keys.example.org", "other.example.org")
	r, err := c.Do(t.Context(), publish.Request{Host: "keys.example.org", Path: "/", MaxBytes: 1000})
	if err != nil || r.Status != http.StatusFound || n != 1 {
		t.Errorf("%+v, %v after %d questions", r, err, n)
	}
}

func TestWhatIsNoAnswerHasFixedWords(t *testing.T) {
	long := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, strings.Repeat("EVIL", 100)) })
	hang := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	drip := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
		}
	})
	headers := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X", strings.Repeat("EVIL", maxHeaderBytes))
	})
	cut := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "50")
		_, _ = io.WriteString(w, "EVIL")
	})
	for name, tc := range map[string]struct {
		h     http.Handler
		host  string
		limit time.Duration
		want  error
	}{
		"too long":           {long, "keys.example.org", 10 * time.Second, ErrTooLong},
		"it never answers":   {hang, "keys.example.org", 200 * time.Millisecond, ErrTime},
		"it answers slowly":  {drip, "keys.example.org", 200 * time.Millisecond, ErrTime},
		"long headers":       {headers, "keys.example.org", 10 * time.Second, ErrConnection},
		"cut in the middle":  {cut, "keys.example.org", 10 * time.Second, ErrConnection},
		"the name of others": {long, "wrong.example.org", 10 * time.Second, ErrNotProven},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := local(t, tc.limit, tc.h, "keys.example.org")
			r, err := c.Do(t.Context(), publish.Request{Host: tc.host, Path: "/", MaxBytes: 100})
			if r != nil || err != tc.want { //nolint:errorlint // the very value: nothing of the library is in it
				t.Errorf("%+v, %v; want %v", r, err, tc.want)
			}
		})
	}
}

func TestTheReasonsOfTheLibraryAreNotRepeated(t *testing.T) {
	proxy := func(*http.Request) (*url.URL, error) {
		return nil, errors.New("proxy http://ada:password@proxy.example.org")
	}
	c := newClient(nil, nil, proxy, time.Second)
	if _, err := c.Do(t.Context(), publish.Request{Host: "keys.example.org", Path: "/"}); !errors.Is(err, ErrConnection) || strings.Contains(err.Error(), "password") {
		t.Errorf("%v", err)
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "keys.example.org", IsNotFound: true}
	}
	c = newClient(dial, nil, nil, time.Second)
	if _, err := c.Do(t.Context(), publish.Request{Host: "keys.example.org", Path: "/"}); !errors.Is(err, ErrUnknownName) {
		t.Errorf("%v", err)
	}
}

// The whole way over a real connection on this computer: look, send, read back, read a public list.
func TestAKeyGoesToALocalServerAndIsReadBack(t *testing.T) {
	const older = "keys.example.org"
	world := servertest.New(publish.OpenPGPOrg, older, publish.GitHub)
	names := []string{publish.OpenPGPOrg, older, publish.GitHub}
	c, _ := local(t, time.Minute, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodGet {
			body = nil
		}
		a, err := world.Do(r.Context(), publish.Request{Host: r.Host, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Body: body, ContentType: r.Header.Get("Content-Type"), MaxBytes: 1 << 20})
		if err != nil {
			t.Errorf("%s: %v", r.Host, err)
			return
		}
		w.Header().Set("Content-Type", a.ContentType)
		w.WriteHeader(a.Status)
		_, _ = w.Write(a.Body)
	}), names...)
	cert := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Ada Example", Email: "ada@example.com"}}, Subkeys: exporttest.EncryptionAndSigning, PublicOnly: true}).File
	k, err := publish.NewKey("A", true, cert, cert)
	if err != nil {
		t.Fatal(err)
	}
	keys := []*publish.Key{k}
	var orders []publish.Order
	for _, s := range publish.Look(t.Context(), c, names[:2], keys) {
		if s.Keys[0].State != publish.StateNotThere {
			t.Fatalf("%s: %+v", s.Server, s.Keys[0])
		}
		orders = append(orders, publish.Order{Server: s.Server, Keys: s.ToSend()})
	}
	sent := publish.Send(t.Context(), c, orders, keys)
	if len(sent) != 2 || !sent[0].Good() || !sent[1].Good() || sent[0].After.Keys[0].State != publish.StateWaitsForMail || sent[1].After.Keys[0].State != publish.StateSame {
		t.Errorf("%+v", sent)
	}
	world.At(publish.GitHub).Lists["ada"] = [][]byte{cert}
	if g := publish.LookAtGitHub(t.Context(), c, "ada", keys); g.State != "" || len(g.Keys) != 1 || g.Keys[0].State != publish.StateSame {
		t.Errorf("%+v", g)
	}
}

func TestARunThatIsCancelledSaysSo(t *testing.T) {
	c, _ := local(t, 10*time.Second, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }), "keys.example.org")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Do(ctx, publish.Request{Host: "keys.example.org", Path: "/", MaxBytes: 1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
}

func TestOnlyTheNameOfAServerIsAsked(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("it was dialled") }
	c := newClient(dial, nil, nil, time.Second)
	for _, host := range []string{"", "localhost", "127.0.0.1", "[::1]", "keys.example.org:8080", "a@keys.example.org", "keys.example.org/x", "KEYS.example.org"} {
		if _, err := c.Do(t.Context(), publish.Request{Host: host, Path: "/"}); !errors.Is(err, errHost) {
			t.Errorf("%q: %v", host, err)
		}
	}
}
