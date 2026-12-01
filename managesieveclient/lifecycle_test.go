package managesieveclient_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-managesieve/managesieve"
	"github.com/migadu/go-managesieve/managesieveclient"
)

type recordingDeadlineConn struct {
	readsConn
	deadlines []time.Time
}

func (c *recordingDeadlineConn) SetDeadline(deadline time.Time) error {
	c.deadlines = append(c.deadlines, deadline)
	return nil
}

func TestOperationDeadlinesAreRestored(t *testing.T) {
	conn := &recordingDeadlineConn{readsConn: readsConn{reads: []any{
		"OK\r\n", `NO "unavailable"` + "\r\n", `OK "raw"` + "\r\n", "OK\r\n", "OK\r\n",
	}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	deadline, _ := ctx.Deadline()
	c, err := managesieveclient.NewClient(ctx, conn, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if want := []time.Time{deadline, {}}; !slices.Equal(conn.deadlines, want) {
		t.Fatalf("greeting deadlines = %v, want %v", conn.deadlines, want)
	}

	persistent := deadline.Add(time.Hour)
	if err := c.SetDeadline(persistent); err != nil {
		t.Fatal(err)
	}
	var refusal *managesieveclient.ProtocolError
	if err := c.Noop(ctx); !errors.As(err, &refusal) || refusal.Status != "NO" {
		t.Fatalf("NOOP = %v, want a recoverable NO", err)
	}
	if response, err := c.Cmd(ctx, "NOOP"); err != nil || response != `OK "raw"` {
		t.Fatalf("Cmd = %q, %v", response, err)
	}
	cancel()

	later, cancelLater := context.WithDeadline(context.Background(), persistent.Add(time.Hour))
	defer cancelLater()
	if err := c.Noop(later); err != nil {
		t.Fatalf("NOOP with a longer deadline: %v", err)
	}
	if err := c.Noop(context.Background()); err != nil {
		t.Fatalf("NOOP without an operation deadline: %v", err)
	}
	if want := []time.Time{deadline, {}, persistent, deadline, persistent, deadline, persistent}; !slices.Equal(conn.deadlines, want) {
		t.Errorf("deadlines = %v, want %v", conn.deadlines, want)
	}
}

func TestContextCancellationInterruptsReadAndClosesConnection(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if _, err := io.WriteString(server, "OK\r\n"); err != nil {
			return
		}
		if _, err := bufio.NewReader(server).ReadString('\n'); err == nil {
			cancel()
		}
	}()
	initCtx, cancelInit := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelInit()
	c, err := managesieveclient.NewClient(initCtx, client, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Noop(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("NOOP = %v, want context.Canceled", err)
		}
	case <-initCtx.Done():
		t.Fatal("cancellation did not interrupt the read")
	}
	if err := c.Noop(context.Background()); !errors.Is(err, context.Canceled) {
		t.Errorf("next NOOP = %v, want the terminal cancellation", err)
	}
}

// A line ends in LF, with or without a CR before it. One the server does not
// end is no line.
func TestResponseLineRequiresALineEnd(t *testing.T) {
	for _, test := range []struct {
		name      string
		reply     string
		readError error
		wantError error
	}{
		{name: "EOF", reply: "OK", readError: io.EOF, wantError: io.ErrUnexpectedEOF},
		{name: "EOF after CR", reply: "OK\r", readError: io.EOF, wantError: io.ErrUnexpectedEOF},
		{name: "read deadline", reply: "OK", readError: os.ErrDeadlineExceeded, wantError: os.ErrDeadlineExceeded},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			reads := []any{"OK\r\n", test.reply}
			if test.readError != nil {
				reads = append(reads, test.readError)
			}
			c, err := managesieveclient.NewClient(ctx, &readsConn{reads: reads}, managesieveclient.Options{})
			if err != nil {
				t.Fatal(err)
			}
			first := c.Noop(ctx)
			if first == nil {
				t.Fatal("NOOP accepted an incomplete response line")
			}
			if !errors.Is(first, test.wantError) {
				t.Errorf("NOOP = %v, want %v", first, test.wantError)
			}
			if err := c.Noop(ctx); !errors.Is(err, first) {
				t.Errorf("next NOOP = %v, want the terminal read error", err)
			}
		})
	}
}

// A line of MaxLineLength octets is read whatever its line end and however
// the reads split it.
func TestResponseLineAtLimitWithSplitLineEnd(t *testing.T) {
	const limit = 4095
	line := `OK (X-TEST ` + strings.Repeat("x", limit-len(`OK (X-TEST )`)) + `)`
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		reads []any
	}{
		{"split CRLF", []any{line + "\r", "\n"}},
		{"LF", []any{line + "\n"}},
		{"LF read apart", []any{line, "\n"}},
	} {
		c, err := managesieveclient.NewClient(ctx, &readsConn{reads: append([]any{"OK\r\n"}, tc.reads...)}, managesieveclient.Options{MaxLineLength: limit})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Noop(ctx); err != nil {
			t.Errorf("NOOP at the limit, %s: %v", tc.name, err)
		}
	}
}

// Servers built on line-oriented libraries end their lines with a bare LF.
// Such lines are read as lines ending in CRLF are, and so are the octets of a
// literal after them.
func TestResponseLinesEndingInBareLF(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{},
		"\"IMPLEMENTATION\" \"Example\"\n\"NOTIFY\" {11}\nxmpp mailto\n\"SIEVE\" \"fileinto\"\r\nOK \"ready\"\n",
		"\"main\" ACTIVE\n\"other\"\nOK\n",
		"{12}\nkeep;\r\nstop;\nOK\n",
		"\"keep;\"\nOK\r\n",
		"NO (NONEXISTENT) {7}\nmissing\n",
		"OK\n")
	want := map[string]string{"IMPLEMENTATION": "Example", "NOTIFY": "xmpp mailto", "SIEVE": "fileinto"}
	if got := c.Capabilities(); !reflect.DeepEqual(got, want) {
		t.Errorf("capabilities = %q, want %q", got, want)
	}
	if got := c.Greeting(); got != `OK "ready"` {
		t.Errorf("greeting = %q", got)
	}
	scripts, err := c.ListScripts(ctx)
	if want := []managesieve.ScriptInfo{{Name: "main", Active: true}, {Name: "other"}}; err != nil || !reflect.DeepEqual(scripts, want) {
		t.Fatalf("listed %+v, %v; want %+v", scripts, err, want)
	}
	for _, want := range []string{"keep;\r\nstop;", "keep;"} {
		if got, err := c.GetScript(ctx, "main"); err != nil || got != want {
			t.Fatalf("read %q, %v; want %q", got, err, want)
		}
	}
	if _, err := c.GetScript(ctx, "missing"); refusal(t, err, "NONEXISTENT").Message != "missing" {
		t.Errorf("refusal = %v", err)
	}
	if err := c.Noop(ctx); err != nil {
		t.Errorf("NOOP after a refusal ending in LF: %v", err)
	}
}

// Quit sends LOGOUT, traced as any command is, and closes the connection
// without waiting for the server's answer, which may be slow or never come.
func TestQuitDoesNotWaitForTheAnswerToLogout(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	received := make(chan string, 2)
	go func() {
		server.Write([]byte("OK\r\n"))
		r := bufio.NewReader(server)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				received <- "closed"
				return
			}
			received <- line
		}
	}()
	var trace bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := managesieveclient.NewClient(ctx, client, managesieveclient.Options{Debug: &trace})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := c.Quit(ctx); err != nil {
		t.Errorf("Quit = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Quit took %v, waiting for an answer", elapsed)
	}
	if got := <-received; got != "LOGOUT\r\n" {
		t.Errorf("the server read %q, want LOGOUT", got)
	}
	if got := <-received; got != "closed" {
		t.Errorf("the server read %q, want the connection closed", got)
	}
	if want := "S: OK\nC: LOGOUT\n"; trace.String() != want {
		t.Errorf("trace:\n%s\nwant:\n%s", trace.String(), want)
	}
	if err := c.Noop(ctx); err == nil {
		t.Error("a command after Quit went through")
	}
}

// Quit's write is bounded by its context, and the connection is closed
// whether LOGOUT went or not.
func TestQuitIsBoundedByItsContext(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go server.Write([]byte("OK\r\n")) // and nothing more read
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := managesieveclient.NewClient(ctx, client, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	short, cancelShort := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelShort()
	start := time.Now()
	if err := c.Quit(short); err == nil {
		t.Error("Quit = nil, though LOGOUT could not be sent")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("Quit took %v", elapsed)
	}
	if !closed(c) {
		t.Error("the connection was left open")
	}
}

// Quit after the connection is closed, by Close or after an error, sends
// nothing and reports nothing.
func TestQuitAfterTheConnectionIsClosed(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n")
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Quit(ctx); err != nil {
		t.Errorf("Quit after Close = %v", err)
	}

	c, ctx, sent := scripted(t, managesieveclient.Options{}, "OK\r\n", "BYE\r\n", "OK\r\n")
	if err := c.Noop(ctx); err == nil {
		t.Fatal("NOOP answered BYE went through")
	}
	<-sent
	if err := c.Quit(ctx); err != nil {
		t.Errorf("Quit after BYE = %v", err)
	}
	select {
	case command := <-sent:
		t.Errorf("the server read %q after BYE", command)
	case <-time.After(50 * time.Millisecond):
	}
}
