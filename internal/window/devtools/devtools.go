// Package devtools is a small client of the DevTools protocol of Chrome and Chromium, for a browser that this program
// started itself with --remote-debugging-pipe. It speaks over two streams that the caller gives it and opens no port.
//
// A message is one JSON object that ends with a zero byte. The client sends a command with [Client.Call] and waits for
// its answer. What the browser tells on its own is an [Event], and the events go to one handler, one after the other, in
// the order in which the browser sent them.
//
// # Secrets
//
// A key press of a person comes as an event. So the bytes of a message are cleared when the handler has returned, and the
// handler keeps none of them. The client writes no log, and an error of it never holds the bytes of a message.
//
// # Limits
//
// A page can make its browser send as much as it likes. A message above [MaxMessage] bytes and a queue of more than
// [MaxQueue] waiting events end the client: the caller ends the window then.
package devtools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// MaxMessage is the most bytes of one message of the browser.
	MaxMessage = 16 << 20
	// MaxQueue is the most events that wait for the handler.
	MaxQueue = 4096
	// writeWait is the longest time that the browser may leave a message unread.
	writeWait = 10 * time.Second
	// firstBuffer is the size of the first read buffer, which grows up to [MaxMessage].
	firstBuffer = 64 << 10
)

var (
	// ErrClosed marks a client whose streams have ended: the browser is gone, or the client was closed.
	ErrClosed = errors.New("devtools: the connection to the browser has ended")
	// ErrTooMuch marks a browser that sent a message, or a number of events, above the limits.
	ErrTooMuch = errors.New("devtools: the browser sent more than this program takes")
	// ErrMalformed marks a message that is not of the protocol.
	ErrMalformed = errors.New("devtools: the browser sent a message that cannot be read")
)

// CallError is the answer of the browser that it did not carry out a command.
type CallError struct {
	// Method is the command.
	Method string
	// Code and Message are what the browser said.
	Code    int
	Message string
}

func (e *CallError) Error() string {
	return fmt.Sprintf("devtools: %s was refused: %s (%d)", e.Method, e.Message, e.Code)
}

// Event is something that the browser tells on its own.
type Event struct {
	// Session is the page that it is about. It is empty for the browser itself.
	Session string
	// Method is the name of the event.
	Method string
	// Params is the JSON object of the event. It is cleared when the handler returns.
	Params json.RawMessage
}

// envelope is the outer form of every message.
type envelope struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *refused        `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
}

type refused struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Client is one connection to one browser. It is safe for use by several goroutines.
type Client struct {
	send    io.WriteCloser
	receive io.ReadCloser

	writing sync.Mutex // one message at a time

	mu     sync.Mutex
	last   int64
	calls  map[int64]chan envelope
	err    error
	events chan Event
	done   chan struct{}
	ended  sync.WaitGroup
}

// New starts the client. It writes to send and reads from receive, and it owns both from now on. The handler is called
// for each event on one goroutine; it may use [Client.Call], and it must not call [Client.Close].
func New(send io.WriteCloser, receive io.ReadCloser, handler func(Event)) *Client {
	c := &Client{
		send:    send,
		receive: receive,
		calls:   map[int64]chan envelope{},
		events:  make(chan Event, MaxQueue),
		done:    make(chan struct{}),
	}
	c.ended.Add(2)
	go c.read()
	go c.handle(handler)
	return c
}

// Done is closed when the connection has ended.
func (c *Client) Done() <-chan struct{} { return c.done }

// Err says why the connection ended, and is nil while it lives.
func (c *Client) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close ends the connection and returns when the handler has returned for the last time.
func (c *Client) Close() {
	c.end(ErrClosed)
	c.ended.Wait()
}

// end closes both streams, once, and keeps the first reason.
func (c *Client) end(why error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = why
	_ = c.send.Close()
	_ = c.receive.Close()
	close(c.done)
}

// Call sends one command and waits for the answer, for the end of ctx or for the end of the connection. session is empty
// for a command to the browser itself. The answer is decoded into result, unless that is nil. An answer that says no is
// a [*CallError].
func (c *Client) Call(ctx context.Context, session, method string, params, result any) error {
	if params == nil {
		params = struct{}{}
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("devtools: %s: %w", method, err)
	}
	answer := make(chan envelope, 1)
	id, err := c.register(answer)
	if err != nil {
		return err
	}
	defer c.forget(id)
	message, err := json.Marshal(envelope{ID: id, Method: method, Params: raw, SessionID: session})
	if err != nil {
		return fmt.Errorf("devtools: %s: %w", method, err)
	}
	if err := c.write(append(message, 0)); err != nil {
		return err
	}
	select {
	case a := <-answer:
		return a.into(method, result)
	case <-ctx.Done():
		return fmt.Errorf("devtools: %s: %w", method, ctx.Err())
	case <-c.done:
	}
	// The answer may have come together with the end.
	select {
	case a := <-answer:
		return a.into(method, result)
	default:
		return c.Err()
	}
}

func (a envelope) into(method string, result any) error {
	if a.Error != nil {
		return &CallError{Method: method, Code: a.Error.Code, Message: a.Error.Message}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(a.Result, result); err != nil {
		return fmt.Errorf("%w: the answer to %s", ErrMalformed, method)
	}
	return nil
}

func (c *Client) register(answer chan envelope) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	c.last++
	c.calls[c.last] = answer
	return c.last, nil
}

func (c *Client) forget(id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.calls, id)
}

// write sends one whole message. A browser that does not read it ends the connection, because half a message may be out.
func (c *Client) write(message []byte) error {
	c.writing.Lock()
	defer c.writing.Unlock()
	if d, ok := c.send.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(writeWait))
	}
	if _, err := c.send.Write(message); err != nil {
		c.end(ErrClosed)
		return c.Err()
	}
	return nil
}

// read cuts the stream into messages. Every byte that was read is cleared once it was used.
func (c *Client) read() {
	defer c.ended.Done()
	defer close(c.events)
	buffer := make([]byte, firstBuffer)
	defer func() { clear(buffer) }()
	filled := 0
	for {
		n, err := c.receive.Read(buffer[filled:])
		searched := filled
		filled += n
		start := 0
		for {
			i := bytes.IndexByte(buffer[searched:filled], 0)
			if i < 0 {
				break
			}
			if why := c.message(buffer[start : searched+i]); why != nil {
				c.end(why)
				return
			}
			start = searched + i + 1
			searched = start
		}
		left := copy(buffer, buffer[start:filled])
		clear(buffer[left:filled])
		filled = left
		if err != nil {
			c.end(ErrClosed)
			return
		}
		if filled < len(buffer) {
			continue
		}
		if len(buffer) >= MaxMessage {
			c.end(ErrTooMuch)
			return
		}
		larger := make([]byte, min(2*len(buffer), MaxMessage))
		copy(larger, buffer)
		clear(buffer)
		buffer = larger
	}
}

// message gives one message to the call that waits for it, or to the handler. The bytes are the caller's again after it.
func (c *Client) message(raw []byte) error {
	var m envelope
	if err := json.Unmarshal(raw, &m); err != nil {
		return ErrMalformed
	}
	if m.ID != 0 || m.Method == "" {
		c.mu.Lock()
		answer := c.calls[m.ID]
		delete(c.calls, m.ID)
		c.mu.Unlock()
		if answer != nil {
			answer <- m
		}
		return nil
	}
	select {
	case c.events <- Event{Session: m.SessionID, Method: m.Method, Params: m.Params}:
		return nil
	default:
		clear(m.Params)
		return ErrTooMuch
	}
}

// handle gives the events to the handler. After the end the events that still wait are cleared and not handled.
func (c *Client) handle(handler func(Event)) {
	defer c.ended.Done()
	for e := range c.events {
		if c.Err() == nil {
			handler(e)
		}
		clear(e.Params)
	}
}
