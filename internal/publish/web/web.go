// Package web is the one network client of ritueel's own code. It asks one question over https and gives the answer to
// package publish.
//
// It follows no redirection, keeps no cookie and no connection, sends no more than a program name about itself, and takes
// no answer over a limit in size or time. A name must be proven by a certificate that this computer trusts, and there is
// no way around that. It uses the proxy that the environment names (HTTPS_PROXY), as other programs do.
//
// A program that is built with the tag offline has none of it (record 0011, rule 3): only cmd/ritueel links it, in a file
// that the tag leaves out.
package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/publish"
)

// The limits of one question.
const (
	connectTime    = 10 * time.Second
	wholeTime      = 30 * time.Second
	maxHeaderBytes = 64 << 10
)

// The reasons for no answer. They are fixed words: the text of the library can repeat an address with a password of a
// proxy, or bytes of the server.
var (
	ErrTime        = errors.New("there was no answer in time")
	ErrUnknownName = errors.New("this computer finds no server with that name")
	ErrNotProven   = errors.New("the server did not prove its name")
	ErrTooLong     = errors.New("the answer is longer than an answer may be")
	ErrConnection  = errors.New("the connection failed")
	errHost        = errors.New("web: this is not the name of a server")
	errInTest      = errors.New("web: a test does not reach the network")
)

// Client is a [publish.Network].
type Client struct {
	http *http.Client
	time time.Duration
}

// New makes the client of the program. In a test binary it is a client that refuses every question, so that no test can
// reach a server of the world.
func New() *Client {
	if testing.Testing() {
		return &Client{}
	}
	return newClient((&net.Dialer{Timeout: connectTime}).DialContext, nil, http.ProxyFromEnvironment, wholeTime)
}

// newClient makes a client. dial, roots (nil for those of the computer), proxy and limit are what a test sets.
func newClient(dial func(ctx context.Context, network, addr string) (net.Conn, error), roots *x509.CertPool, proxy func(*http.Request) (*url.URL, error), limit time.Duration) *Client {
	return &Client{time: limit, http: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: dial, Proxy: proxy,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			TLSHandshakeTimeout:    connectTime,
			DisableCompression:     true, // an answer that unpacks to more than its size is not asked for
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: maxHeaderBytes,
		},
	}}
}

// Do asks one question. The error is one of the fixed reasons, or that of a context that was cancelled.
func (c *Client) Do(ctx context.Context, r publish.Request) (*publish.Response, error) {
	if c.http == nil {
		return nil, errInTest
	}
	if name, err := publish.ServerName(r.Host); err != nil || name != r.Host {
		return nil, errHost
	}
	limited, cancel := context.WithTimeout(ctx, c.time)
	defer cancel()
	answer, err := c.ask(limited, r)
	switch {
	case err == nil:
		return answer, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	}
	return nil, reason(err)
}

func (c *Client) ask(ctx context.Context, r publish.Request) (*publish.Response, error) {
	method, body := http.MethodGet, io.Reader(nil)
	if r.Body != nil {
		method, body = http.MethodPost, bytes.NewReader(r.Body)
	}
	target := url.URL{Scheme: "https", Host: r.Host, Path: r.Path, RawQuery: r.Query}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ritueel")
	if r.Body != nil {
		req.Header.Set("Content-Type", r.ContentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, r.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > r.MaxBytes {
		return nil, ErrTooLong
	}
	return &publish.Response{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"), Body: data}, nil
}

// reason gives the fixed words for an error of the library.
func reason(err error) error {
	var timed net.Error
	var name *net.DNSError
	var proof *tls.CertificateVerificationError
	switch {
	case errors.Is(err, ErrTooLong):
		return ErrTooLong
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timed) && timed.Timeout():
		return ErrTime
	case errors.As(err, &name) && name.IsNotFound:
		return ErrUnknownName
	case errors.As(err, &proof):
		return ErrNotProven
	}
	return ErrConnection
}

// String and Format print a fixed text, because the client may hold the address of a proxy.
func (*Client) String() string { return "web.Client" }

// Format is the same for every verb.
func (c *Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }
