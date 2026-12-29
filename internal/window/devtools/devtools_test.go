package devtools_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/window/devtools"
)

// played is the browser's side of a client.
type played struct {
	reads *bufio.Reader
	out   net.Conn // what the browser sends
	in    net.Conn // what the browser reads
}

func start(t *testing.T, handler func(devtools.Event)) (*devtools.Client, played) {
	t.Helper()
	ourOut, theirIn := net.Pipe()
	ourIn, theirOut := net.Pipe()
	c := devtools.New(ourOut, ourIn, handler)
	t.Cleanup(c.Close)
	return c, played{reads: bufio.NewReader(theirIn), out: theirOut, in: theirIn}
}

type sent struct {
	ID        int64
	Method    string
	SessionID string `json:"sessionId"`
	Params    json.RawMessage
}

func (p played) next(t *testing.T) sent {
	t.Helper()
	text, err := p.reads.ReadString(0)
	if err != nil {
		t.Error(err)
	}
	var m sent
	if err := json.Unmarshal([]byte(strings.TrimSuffix(text, "\x00")), &m); err != nil {
		t.Error(err)
	}
	return m
}

func (p played) say(t *testing.T, text string) {
	t.Helper()
	if _, err := io.WriteString(p.out, text); err != nil {
		t.Error(err)
	}
}

func TestCallSendsAMessageAndGetsItsAnswer(t *testing.T) {
	c, b := start(t, func(devtools.Event) {})
	go func() {
		m := b.next(t)
		if m.Method != "Page.navigate" || m.SessionID != "S1" || string(m.Params) != `{"url":"https://ritueel.invalid/"}` {
			t.Errorf("the message is %+v", m)
		}
		// An answer to nobody, and the answer in two pieces.
		b.say(t, `{"id":99,"result":{}}`+"\x00")
		b.say(t, fmt.Sprintf(`{"id":%d,"res`, m.ID))
		b.say(t, `ult":{"frameId":"F1"}}`+"\x00")
	}()
	var out struct{ FrameID string }
	if err := c.Call(t.Context(), "S1", "Page.navigate", map[string]any{"url": "https://ritueel.invalid/"}, &out); err != nil || out.FrameID != "F1" {
		t.Errorf("the answer is %+v, %v", out, err)
	}
}

func TestCallSaysWhatTheBrowserRefused(t *testing.T) {
	c, b := start(t, func(devtools.Event) {})
	go func() {
		b.say(t, fmt.Sprintf(`{"id":%d,"error":{"code":-32601,"message":"no such method"}}`+"\x00", b.next(t).ID))
	}()
	err := c.Call(t.Context(), "", "No.such", nil, nil)
	var refused *devtools.CallError
	if !errors.As(err, &refused) || refused.Code != -32601 || refused.Method != "No.such" {
		t.Errorf("the error is %v", err)
	}
}

func TestCallEndsWithItsContext(t *testing.T) {
	c, b := start(t, func(devtools.Event) {})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		b.next(t)
		cancel()
	}()
	if err := c.Call(ctx, "", "Slow.one", nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("the error is %v", err)
	}
	if c.Err() != nil {
		t.Errorf("the client ended: %v", c.Err())
	}
}

func TestEventsComeInOrderAndTheirBytesAreCleared(t *testing.T) {
	var kept []json.RawMessage
	var order []string
	done := make(chan struct{})
	c, b := start(t, func(e devtools.Event) {
		order = append(order, e.Session+e.Method+string(e.Params))
		kept = append(kept, e.Params)
		if len(order) == 3 {
			close(done)
		}
	})
	b.say(t, `{"method":"A","params":{"n":1}}`+"\x00"+`{"method":"B","sessionId":"S","params":{"n":2}}`+"\x00"+`{"method":"C","params":{"key":"q"}}`+"\x00")
	<-done
	c.Close()
	if got := strings.Join(order, " "); got != `A{"n":1} SB{"n":2} C{"key":"q"}` {
		t.Errorf("the events are %s", got)
	}
	for _, k := range kept {
		if strings.Trim(string(k), "\x00") != "" {
			t.Errorf("the bytes of an event are still there: %q", k)
		}
	}
}

func TestTheHandlerMayCall(t *testing.T) {
	result := make(chan error, 1)
	var c *devtools.Client
	ready := make(chan struct{})
	c, b := start(t, func(devtools.Event) {
		<-ready
		result <- c.Call(t.Context(), "", "From.handler", nil, nil)
	})
	close(ready)
	b.say(t, `{"method":"A"}`+"\x00")
	b.say(t, fmt.Sprintf(`{"id":%d,"result":{}}`+"\x00", b.next(t).ID))
	if err := <-result; err != nil {
		t.Error(err)
	}
}

func TestAMessageLargerThanTheFirstBufferIsRead(t *testing.T) {
	got := make(chan int, 1)
	_, b := start(t, func(e devtools.Event) { got <- len(e.Params) })
	text := strings.Repeat("a", 300_000)
	b.say(t, `{"method":"Large","params":"`+text+`"}`+"\x00")
	if n := <-got; n != len(text)+2 {
		t.Errorf("the event has %d bytes", n)
	}
}

func TestWhatEndsTheClient(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	for name, c := range map[string]struct {
		do   func(t *testing.T, b played)
		want error
	}{
		"the browser ends": {func(_ *testing.T, b played) { _ = b.out.Close() }, devtools.ErrClosed},
		"no JSON":          {func(t *testing.T, b played) { b.say(t, "hello\x00") }, devtools.ErrMalformed},
		"a message without an end": {func(_ *testing.T, b played) {
			part := []byte(strings.Repeat("a", 1<<20))
			for range devtools.MaxMessage/len(part) + 1 {
				if _, err := b.out.Write(part); err != nil {
					return
				}
			}
		}, devtools.ErrTooMuch},
		"a flood of events": {func(_ *testing.T, b played) {
			for range devtools.MaxQueue + 2 {
				if _, err := io.WriteString(b.out, `{"method":"Flood"}`+"\x00"); err != nil {
					return
				}
			}
		}, devtools.ErrTooMuch},
	} {
		t.Run(name, func(t *testing.T) {
			ourOut, theirIn := net.Pipe()
			ourIn, theirOut := net.Pipe()
			client := devtools.New(ourOut, ourIn, func(devtools.Event) { <-block })
			waits := make(chan error, 1)
			b := played{reads: bufio.NewReader(theirIn), out: theirOut, in: theirIn}
			go func() { waits <- client.Call(context.Background(), "", "Wait.for", nil, nil) }()
			b.next(t)
			c.do(t, b)
			select {
			case <-client.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("the client lives on")
			}
			if !errors.Is(client.Err(), c.want) {
				t.Errorf("the client ended with %v", client.Err())
			}
			if err := <-waits; !errors.Is(err, c.want) {
				t.Errorf("the open call got %v", err)
			}
			if err := client.Call(t.Context(), "", "Too.late", nil, nil); !errors.Is(err, c.want) {
				t.Errorf("a later call got %v", err)
			}
		})
	}
}
