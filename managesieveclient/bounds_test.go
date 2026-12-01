package managesieveclient_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-managesieve/managesieveclient"
)

// capServer serves one connection whose greeting is n capability lines
// followed by the OK line.
func capServer(t *testing.T, n int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "\"CAP%d\" \"v\"\r\n", i)
		}
		b.WriteString("OK \"ready\"\r\n")
		conn.Write([]byte(b.String()))
		time.Sleep(200 * time.Millisecond)
	}()
	return ln.Addr().String()
}

// TestMaxCapabilityLinesBound: MaxCapabilityLines bounds the TOTAL number of
// lines accepted in a block (including the terminating OK). A block of
// exactly the limit is accepted; one more line is rejected — previously an
// off-by-one accepted limit+1 lines.
func TestMaxCapabilityLinesBound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 3 capability lines + OK = 4 lines: exactly at the bound, accepted.
	c, err := managesieveclient.Dial(ctx, capServer(t, 3), managesieveclient.Options{MaxCapabilityLines: 4})
	if err != nil {
		t.Fatalf("block of exactly MaxCapabilityLines lines rejected: %v", err)
	}
	c.Close()

	// 4 capability lines + OK = 5 lines: one over the bound, rejected.
	if c, err := managesieveclient.Dial(ctx, capServer(t, 4), managesieveclient.Options{MaxCapabilityLines: 4}); err == nil {
		c.Close()
		t.Error("block of MaxCapabilityLines+1 lines accepted (off-by-one)")
	}
}

// block is a capability block or a script listing, by how it is read, of n
// octets: one name, and the OK line.
func block(n int) string {
	return `"` + strings.Repeat("n", n-len("\"\"\r\nOK\r\n")) + "\"\r\nOK\r\n"
}

// An exchange reads at most MaxResponseBytes octets: an answer of that many is
// read, one of an octet more is refused, and the client closes the
// connection. The greeting is an exchange, and each command's answer has the
// whole bound to itself.
func TestMaxResponseBytesBoundsEachExchange(t *testing.T) {
	const limit = 64
	ctx := context.Background()
	opts := managesieveclient.Options{MaxResponseBytes: limit}

	c, err := managesieveclient.NewClient(ctx, &readsConn{reads: []any{block(limit), block(limit), block(limit)}}, opts)
	if err != nil {
		t.Fatalf("a greeting of MaxResponseBytes octets: %v", err)
	}
	for i := range 2 {
		if scripts, err := c.ListScripts(ctx); err != nil || len(scripts) != 1 {
			t.Fatalf("listing %d, of MaxResponseBytes octets: %v, %v", i+1, scripts, err)
		}
	}

	if _, err := managesieveclient.NewClient(ctx, &readsConn{reads: []any{block(limit + 1)}}, opts); !errors.Is(err, managesieveclient.ErrResponseTooLarge) {
		t.Errorf("a greeting of an octet more = %v, want ErrResponseTooLarge", err)
	}

	c, err = managesieveclient.NewClient(ctx, &readsConn{reads: []any{block(limit), block(limit + 1), block(limit)}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if scripts, err := c.ListScripts(ctx); !errors.Is(err, managesieveclient.ErrResponseTooLarge) {
		t.Fatalf("a listing of an octet more = %v, %v; want ErrResponseTooLarge", scripts, err)
	}
	if err := c.Noop(ctx); !errors.Is(err, managesieveclient.ErrResponseTooLarge) {
		t.Errorf("the next command = %v, want the error that closed the connection", err)
	}
}

// What a server sends past MaxResponseBytes is not read, though each line,
// each string and the number of them are within their own bounds: a listing
// of scripts named by literals, a status whose code arguments are literals
// without end, capability lines.
func TestAnAnswerPastMaxResponseBytesIsNotReadToTheEnd(t *testing.T) {
	const limit = 1 << 16
	literal := "{1000}\r\n" + strings.Repeat("x", 1000)
	for _, tc := range []struct {
		name         string
		send         func(context.Context, *managesieveclient.Client) error
		prefix, unit string
	}{
		{"listing", func(ctx context.Context, c *managesieveclient.Client) error {
			_, err := c.ListScripts(ctx)
			return err
		}, "", literal + "\r\n"},
		{"code arguments", func(ctx context.Context, c *managesieveclient.Client) error {
			return c.Noop(ctx)
		}, "NO (X-TEST", " " + literal},
		{"capabilities", func(ctx context.Context, c *managesieveclient.Client) error {
			_, err := c.Capability(ctx)
			return err
		}, "", "\"X-CAPABILITY\" " + literal + "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			sent := make(chan int, 1)
			go func() {
				defer server.Close()
				server.Write([]byte("OK\r\n"))
				if _, err := bufio.NewReader(server).ReadString('\n'); err != nil {
					sent <- 0
					return
				}
				total, _ := server.Write([]byte(tc.prefix))
				for total < 64*limit {
					n, err := server.Write([]byte(tc.unit))
					total += n
					if err != nil {
						break
					}
				}
				sent <- total
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := managesieveclient.NewClient(ctx, client, managesieveclient.Options{
				MaxResponseBytes:   limit,
				MaxScripts:         1 << 20,
				MaxCapabilityLines: 1 << 20,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.send(ctx, c); !errors.Is(err, managesieveclient.ErrResponseTooLarge) {
				t.Errorf("answer = %v, want ErrResponseTooLarge", err)
			}
			if total := <-sent; total > 2*limit {
				t.Errorf("read %d octets, past the %d MaxResponseBytes allows", total, limit)
			}
		})
	}
}

// The default bound reads the longest script a server can send, quoted with
// every octet escaped, and the lines around it, and refuses a listing of
// 2.5 MiB, though its lines and their number are within bounds.
func TestTheDefaultMaxResponseBytes(t *testing.T) {
	const maxString = 1 << 20
	script := strings.Repeat(`\`, maxString)
	name := strings.Repeat("n", 2500)
	listing := strings.Repeat(`"`+name+"\"\r\n", 1024) + "OK\r\n"
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n",
		`"`+strings.Repeat(`\\`, maxString)+"\"\r\nOK\r\n", listing)
	if got, err := c.GetScript(ctx, "longest"); err != nil || got != script {
		t.Fatalf("read %d octets, %v; want the %d of the script", len(got), err, len(script))
	}
	if scripts, err := c.ListScripts(ctx); !errors.Is(err, managesieveclient.ErrResponseTooLarge) {
		t.Errorf("a listing of %d octets = %d scripts, %v; want ErrResponseTooLarge", len(listing), len(scripts), err)
	}
}

// The TLS handshake is not counted against an exchange: the octets are
// counted as the protocol reads them. Over STARTTLS the greeting, the answer
// to STARTTLS and the capabilities sent over TLS are three exchanges.
func TestMaxResponseBytesLeavesOutTheTLSHandshake(t *testing.T) {
	const limit = 256
	serverTLS := testTLSConfig(t)
	for _, implicit := range []bool{true, false} {
		t.Run(fmt.Sprintf("implicit %v", implicit), func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				r := bufio.NewReader(conn)
				if implicit {
					conn = tls.Server(conn, serverTLS)
					r = bufio.NewReader(conn)
				} else {
					conn.Write([]byte(block(limit)))
					if _, err := r.ReadString('\n'); err != nil {
						return
					}
					conn.Write([]byte("OK\r\n"))
					conn = tls.Server(conn, serverTLS)
					r = bufio.NewReader(conn)
				}
				conn.Write([]byte(block(limit)))
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				conn.Write([]byte("OK\r\n"))
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := managesieveclient.Dial(ctx, ln.Addr().String(), managesieveclient.Options{
				TLSConfig:        &tls.Config{InsecureSkipVerify: true},
				STARTTLS:         !implicit,
				MaxResponseBytes: limit,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Noop(ctx); err != nil {
				t.Errorf("NOOP over TLS: %v", err)
			}
		})
	}
}
