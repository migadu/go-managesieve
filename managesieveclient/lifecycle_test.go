package managesieveclient_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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

func TestResponseLineRequiresCRLF(t *testing.T) {
	for _, test := range []struct {
		name      string
		reply     string
		readError error
		wantError error
		wantText  string
	}{
		{name: "EOF", reply: "OK", readError: io.EOF, wantError: io.ErrUnexpectedEOF},
		{name: "EOF after CR", reply: "OK\r", readError: io.EOF, wantError: io.ErrUnexpectedEOF},
		{name: "read deadline", reply: "OK", readError: os.ErrDeadlineExceeded, wantError: os.ErrDeadlineExceeded},
		{name: "bare LF", reply: "OK\n", wantText: "missing CRLF"},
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
			if test.wantError != nil && !errors.Is(first, test.wantError) {
				t.Errorf("NOOP = %v, want %v", first, test.wantError)
			}
			if test.wantText != "" && !strings.Contains(first.Error(), test.wantText) {
				t.Errorf("NOOP = %v, want %q", first, test.wantText)
			}
			if err := c.Noop(ctx); !errors.Is(err, first) {
				t.Errorf("next NOOP = %v, want the terminal read error", err)
			}
		})
	}
}

func TestResponseLineAtLimitWithSplitCRLF(t *testing.T) {
	const limit = 4095
	line := `OK (X-TEST ` + strings.Repeat("x", limit-len(`OK (X-TEST )`)) + `)`
	ctx := context.Background()
	c, err := managesieveclient.NewClient(ctx, &readsConn{reads: []any{"OK\r\n", line + "\r", "\n"}}, managesieveclient.Options{MaxLineLength: limit})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Noop(ctx); err != nil {
		t.Errorf("NOOP at the limit with split CRLF: %v", err)
	}
}
