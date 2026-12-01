package managesieveclient_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-managesieve/managesieve"
	"github.com/migadu/go-managesieve/managesieveclient"
)

const maxString = 1 << 20 // the default Options.MaxStringSize

// scripted returns a client of a server that greets with greeting, then
// answers each command it reads, a literal's octets included, with the next
// of replies. sent yields each command as the server read it.
func scripted(t *testing.T, opts managesieveclient.Options, greeting string, replies ...string) (c *managesieveclient.Client, ctx context.Context, sent <-chan string) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	commands := make(chan string, len(replies)+1)
	go func() {
		if _, err := server.Write([]byte(greeting)); err != nil {
			return
		}
		r := bufio.NewReader(server)
		for _, reply := range replies {
			command, err := readCommand(r)
			if err != nil {
				return
			}
			commands <- command
			if _, err := server.Write([]byte(reply)); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	c, err := managesieveclient.NewClient(ctx, client, opts)
	if err != nil {
		t.Fatal(err)
	}
	return c, ctx, commands
}

// readCommand reads a command as RFC 5804 frames it: lines, and the octets
// of each literal a line ends with.
func readCommand(r *bufio.Reader) (string, error) {
	var command strings.Builder
	for {
		line, err := r.ReadString('\n')
		command.WriteString(line)
		if err != nil {
			return command.String(), err
		}
		i := strings.LastIndex(line, "{")
		var size int
		if i < 0 || !strings.HasSuffix(line, "+}\r\n") {
			return command.String(), nil
		}
		if _, err := fmt.Sscanf(line[i:], "{%d+}", &size); err != nil {
			return command.String(), err
		}
		literal := make([]byte, size)
		if _, err := io.ReadFull(r, literal); err != nil {
			return command.String(), err
		}
		command.Write(literal)
	}
}

// closed reports whether the client closed its connection.
func closed(c *managesieveclient.Client) bool {
	c.Conn().SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err := c.Conn().Read(make([]byte, 1))
	return errors.Is(err, io.ErrClosedPipe)
}

// A script's name goes as a string the server reads as it was given: quoted,
// escaping only a quote and a backslash, or as a literal when a quoted string
// cannot hold it.
func TestCommandsNameAScriptAsTheServerReadsIt(t *testing.T) {
	long := strings.Repeat("n", 1025)
	escapedAtLimit := strings.Repeat("n", 1022) + `"`
	escapedOverLimit := strings.Repeat("n", 1023) + `"`
	names := []struct{ name, wire string }{
		{`Kept "by hand" \ here`, `"Kept \"by hand\" \\ here"`},
		{"Family 👨‍👩‍👧", "\"Family 👨‍👩‍👧\""},
		{"Tab\there", "\"Tab\there\""},
		{"line\nbreak", "{10+}\r\nline\nbreak"},
		{"ends\r\n", "{6+}\r\nends\r\n"},
		{"caf\xe9", "{4+}\r\ncaf\xe9"},
		{"nul\x00", "{4+}\r\nnul\x00"},
		{strings.Repeat("n", 1024), `"` + strings.Repeat("n", 1024) + `"`},
		{long, "{1025+}\r\n" + long},
		{escapedAtLimit, `"` + strings.Repeat("n", 1022) + `\""`},
		{escapedOverLimit, "{1024+}\r\n" + escapedOverLimit},
	}
	commands := []struct {
		verb string
		send func(ctx context.Context, c *managesieveclient.Client, name string) error
		tail string
	}{
		{"GETSCRIPT", func(ctx context.Context, c *managesieveclient.Client, name string) error {
			_, err := c.GetScript(ctx, name)
			return err
		}, "\r\n"},
		{"SETACTIVE", func(ctx context.Context, c *managesieveclient.Client, name string) error {
			return c.SetActive(ctx, name)
		}, "\r\n"},
		{"DELETESCRIPT", func(ctx context.Context, c *managesieveclient.Client, name string) error {
			return c.DeleteScript(ctx, name)
		}, "\r\n"},
		{"PUTSCRIPT", func(ctx context.Context, c *managesieveclient.Client, name string) error {
			return c.PutScript(ctx, name, "keep;")
		}, " {5+}\r\nkeep;\r\n"},
		{"HAVESPACE", func(ctx context.Context, c *managesieveclient.Client, name string) error {
			return c.HaveSpace(ctx, name, 42)
		}, " 42\r\n"},
	}
	for _, command := range commands {
		for _, n := range names {
			t.Run(fmt.Sprintf("%s %.20q", command.verb, n.name), func(t *testing.T) {
				reply := "OK\r\n"
				if command.verb == "GETSCRIPT" {
					reply = "{5}\r\nkeep;\r\nOK\r\n"
				}
				c, ctx, sent := scripted(t, managesieveclient.Options{}, "OK\r\n", reply)
				if err := command.send(ctx, c, n.name); err != nil {
					t.Fatal(err)
				}
				if got, want := <-sent, command.verb+" "+n.wire+command.tail; got != want {
					t.Errorf("sent %q, want %q", got, want)
				}
			})
		}
	}
}

// The other commands, with what they send: no name, an empty one, two names.
func TestCommandsAsSent(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(ctx context.Context, c *managesieveclient.Client) error
		want string
	}{
		{"SETACTIVE no script", func(ctx context.Context, c *managesieveclient.Client) error { return c.SetActive(ctx, "") }, "SETACTIVE \"\"\r\n"},
		{"RENAMESCRIPT", func(ctx context.Context, c *managesieveclient.Client) error { return c.RenameScript(ctx, "old", "new") }, "RENAMESCRIPT \"old\" \"new\"\r\n"},
		{"CHECKSCRIPT", func(ctx context.Context, c *managesieveclient.Client) error {
			return c.CheckScript(ctx, "require [\"include\"];\ninclude \"common\";\n")
		}, "CHECKSCRIPT {39+}\r\nrequire [\"include\"];\ninclude \"common\";\n\r\n"},
		{"NOOP", func(ctx context.Context, c *managesieveclient.Client) error { return c.Noop(ctx) }, "NOOP\r\n"},
		{"AUTHENTICATE", func(ctx context.Context, c *managesieveclient.Client) error {
			return c.AuthenticatePlain(ctx, "", "ada@example.com", "pass")
		}, "AUTHENTICATE \"PLAIN\" \"AGFkYUBleGFtcGxlLmNvbQBwYXNz\"\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, sent := scripted(t, managesieveclient.Options{}, "OK\r\n", "OK\r\n")
			if err := tc.send(ctx, c); err != nil {
				t.Fatal(err)
			}
			if got := <-sent; got != tc.want {
				t.Errorf("sent %q, want %q", got, tc.want)
			}
		})
	}
}

// A literal is followed by the line break that ends the command, even when
// the script ends in one, or is empty.
func TestPutScriptEndsTheCommandAfterTheScript(t *testing.T) {
	for _, content := range []string{"keep;\n", "keep;\r\n", ""} {
		c, ctx, sent := scripted(t, managesieveclient.Options{}, "OK\r\n", "OK\r\n")
		if err := c.PutScript(ctx, "alps-filters", content); err != nil {
			t.Errorf("%q: %v", content, err)
		}
		want := fmt.Sprintf("PUTSCRIPT \"alps-filters\" {%d+}\r\n%s\r\n", len(content), content)
		if got := <-sent; got != want {
			t.Errorf("sent %q, want %q", got, want)
		}
	}
}

func TestListScripts(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		want        []managesieve.ScriptInfo
	}{
		{"empty", "OK \"Listscripts completed.\"\r\n", nil},
		{"active and not", "\"catchall\" ACTIVE\r\n\"vacation\"\r\nOK\r\n",
			[]managesieve.ScriptInfo{{Name: "catchall", Active: true}, {Name: "vacation"}}},
		{"escapes in names", `"my \"own\" rules" active` + "\r\n" + `"back\\slash"` + "\r\nOK\r\n",
			[]managesieve.ScriptInfo{{Name: `my "own" rules`, Active: true}, {Name: `back\slash`}}},
		{"literal name", "{10}\r\nline\nbreak ACTIVE\r\nOK\r\n",
			[]managesieve.ScriptInfo{{Name: "line\nbreak", Active: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", tc.reply)
			scripts, err := c.ListScripts(ctx)
			if err != nil || !reflect.DeepEqual(scripts, tc.want) {
				t.Errorf("listed %+v, %v; want %+v", scripts, err, tc.want)
			}
		})
	}
}

// A listing is a name on each line, and ACTIVE after one: anything else, or
// more names than MaxScripts, fails it.
func TestListScriptsRefusesWhatIsNoListing(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"bare word", "catchall\r\nOK\r\n"},
		{"other flag", "\"catchall\" INACTIVE\r\nOK\r\n"},
		{"too many", strings.Repeat("\"s\"\r\n", 3) + "OK\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{MaxScripts: 2}, "OK\r\n", tc.reply)
			if scripts, err := c.ListScripts(ctx); err == nil {
				t.Errorf("listed %+v", scripts)
			}
			if !closed(c) {
				t.Error("the connection was left open, out of step")
			}
		})
	}
}

// A script comes back as a literal, in either form of its header, or as a
// quoted string, its escapes undone.
func TestGetScriptReadsTheScript(t *testing.T) {
	for _, tc := range []struct{ reply, want string }{
		{"{12}\r\nkeep;\r\nstop;\r\nOK\r\n", "keep;\r\nstop;"},
		{"{12+}\r\nkeep;\r\nstop;\r\nOK\r\n", "keep;\r\nstop;"},
		{"{0}\r\n\r\nOK\r\n", ""},
		{`"keep; # \"a\\b\""` + "\r\nOK\r\n", `keep; # "a\b"`},
	} {
		c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", tc.reply)
		got, err := c.GetScript(ctx, "main")
		if err != nil || got != tc.want {
			t.Errorf("%q: read %q, %v; want %q", tc.reply, got, err, tc.want)
		}
	}
}

// What is not one script, a literal whose size cannot be read or that is past
// the limit, fails the read, without a panic, and closes the connection.
func TestGetScriptRefusesWhatIsNoScript(t *testing.T) {
	half := maxString/2 + 1
	part := fmt.Sprintf("{%d}\r\n%s\r\n", half, strings.Repeat("#", half))
	for _, tc := range []struct{ name, reply string }{
		{"negative size", "{-1}\r\nhello\r\nOK\r\n"},
		{"huge size", "{9223372036854775807}\r\nhello\r\nOK\r\n"},
		{"sign first", "{+5}\r\nhello\r\nOK\r\n"},
		{"no size", "{}\r\nhello\r\nOK\r\n"},
		{"unclosed header", "{5\r\nhello\r\nOK\r\n"},
		{"text after header", "{5+}x\r\nhello\r\nOK\r\n"},
		{"past the limit", fmt.Sprintf("{%d}\r\n", maxString+1)},
		{"two strings", part + part + "OK\r\n"},
		{"unclosed quoted", `"keep; # \"a\"` + "\r\nOK\r\n"},
		{"text after script", "\"keep;\" more\r\nOK\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", tc.reply)
			var got string
			var err error
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Fatalf("panicked: %v", p)
					}
				}()
				got, err = c.GetScript(ctx, "main")
			}()
			if err == nil {
				t.Fatalf("read as the script %.40q", got)
			}
			if !closed(c) {
				t.Error("the connection was left open, out of step")
			}
		})
	}
}

func TestGetScriptWithoutDataLeavesTheSessionUsable(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", "OK\r\n", "\"\"\r\nOK\r\n")
	if _, err := c.GetScript(ctx, "missing"); !errors.Is(err, managesieveclient.ErrNoScript) {
		t.Fatalf("missing script: %v", err)
	}
	if got, err := c.GetScript(ctx, "empty"); err != nil || got != "" {
		t.Fatalf("empty script = %q, %v", got, err)
	}
}

func quotedLine(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + "\"\r\n"
}

// A quoted script has the limit a literal has, counted after its escapes are
// undone: its line can be twice as long.
func TestGetScriptBoundsAQuotedScriptAsALiteral(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"plain", strings.Repeat("x", maxString)},
		{"every octet escaped", strings.Repeat(`\`, maxString)},
		{"quotes", "/*" + strings.Repeat(`"`, maxString-4) + "*/"},
		{"UTF-8", strings.Repeat("é", maxString/2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", quotedLine(tc.script)+"OK\r\n")
			if got, err := c.GetScript(ctx, "limits"); err != nil || got != tc.script {
				t.Fatalf("read %d octets, %v; want %d", len(got), err, len(tc.script))
			}
		})
	}
	for _, tc := range []struct{ name, script string }{
		{"one octet over", strings.Repeat("x", maxString+1)},
		{"UTF-8 over", strings.Repeat("é", maxString/2+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", quotedLine(tc.script)+"OK\r\n")
			if got, err := c.GetScript(ctx, "limits"); err == nil {
				t.Fatalf("read %d octets past the limit", len(got))
			}
			if !closed(c) {
				t.Error("the connection was left open, out of step")
			}
		})
	}
}

// A NO's code and its text are read, the text from a literal too, so that the
// next response is read in step; the session goes on after a NO.
func TestARefusalIsReadWholeAndTheSessionGoesOn(t *testing.T) {
	message := "line 2: compiler diagnostic\r\nNO \"this is literal content\""
	for _, tc := range []struct {
		name, reply, code, message string
	}{
		{"quoted", "NO \"no such script\"\r\n", "", "no such script"},
		{"code", "NO (NONEXISTENT) \"no such script\"\r\n", "NONEXISTENT", "no such script"},
		{"code and literal", fmt.Sprintf("NO (WARNINGS) {%d}\r\n%s\r\n", len(message), message), "WARNINGS", message},
		{"hierarchical code", "NO (QUOTA/MAXSIZE) \"too big\"\r\n", "QUOTA/MAXSIZE", "too big"},
		{"quoted parenthesis in code", "NO (TAG \"a) b\") \"done\"\r\n", "TAG", "done"},
		{"lower-case code", "NO (trylater)\r\n", "TRYLATER", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", tc.reply, "OK\r\n")
			perr := refusal(t, c.PutScript(ctx, "main", "keep;"), tc.code)
			if perr.Message != tc.message {
				t.Errorf("message = %q, want %q", perr.Message, tc.message)
			}
			if err := c.SetActive(ctx, "main"); err != nil {
				t.Fatalf("the next command, after the NO: %v", err)
			}
		})
	}
}

func TestScriptWarningsAreReportedAndLeaveTheSessionInStep(t *testing.T) {
	message := "NO \"this line is warning text, not the next response\"\r\nA second warning"
	var warnings []string
	c, ctx, _ := scripted(t, managesieveclient.Options{
		OnWarning: func(text string) { warnings = append(warnings, text) },
	}, "OK\r\n",
		fmt.Sprintf("OK (WARNINGS) {%d}\r\n%s\r\n", len(message), message),
		"OK (warnings) \"line 1: check warning\"\r\n",
		"NO (WARNINGS) \"refused\"\r\n", "OK \"activated\"\r\n")
	if err := c.PutScript(ctx, "main", "keep;"); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckScript(ctx, "keep;"); err != nil {
		t.Fatal(err)
	}
	refusal(t, c.CheckScript(ctx, "keep;"), "WARNINGS")
	if want := []string{message, "line 1: check warning"}; !reflect.DeepEqual(warnings, want) {
		t.Errorf("warnings = %q, want %q", warnings, want)
	}
	if err := c.SetActive(ctx, "main"); err != nil {
		t.Fatalf("the warning was read as the next response: %v", err)
	}
}

// A BYE, a status that cannot be read and a line that is no answer fail the
// command, and none is a NO: the connection is closed, and the next command
// returns the error that closed it.
func TestAnAnswerThatIsNoNoClosesTheConnection(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"BYE", "BYE \"session ended\"\r\n"},
		{"BYE with code", "BYE (TRYLATER) \"shutting down\"\r\n"},
		{"unclosed code", "OK (UNFINISHED\r\nOK\r\n"},
		{"second string after NO", "NO \"first\" \"unexpected\"\r\n"},
		{"oversized literal text", fmt.Sprintf("OK (WARNINGS) {%d}\r\n", maxString+1)},
		{"data line", "\"unexpected\"\r\nOK\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", tc.reply)
			first := c.Noop(ctx)
			var perr *managesieveclient.ProtocolError
			if first == nil || errors.As(first, &perr) && perr.Status == "NO" {
				t.Fatalf("Noop = %v, want an error that is no NO", first)
			}
			if !closed(c) {
				t.Error("the connection was left open, out of step")
			}
			if err := c.Noop(ctx); err == nil || !strings.Contains(err.Error(), first.Error()) {
				t.Errorf("the next command = %v, want the error that closed the connection", err)
			}
		})
	}
}

// A connection the server closed shows as one: the error is the read's.
func TestADroppedConnectionIsAnEOF(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		server.Write([]byte("OK\r\n"))
		bufio.NewReader(server).ReadString('\n')
		server.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := managesieveclient.NewClient(ctx, client, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Noop(ctx); !errors.Is(err, io.EOF) {
		t.Errorf("Noop = %v, want io.EOF", err)
	}
}

// The greeting's capabilities: values unescaped, a value as a literal, and
// an OK whose text runs on past its string, as some servers send.
func TestGreetingCapabilities(t *testing.T) {
	c, _, _ := scripted(t, managesieveclient.Options{}, "\"IMPLEMENTATION\" \"Example \\\"Sieve\\\" 1.0\"\r\n"+
		"\"NOTIFY\" {11}\r\nxmpp mailto\r\n"+
		"\"VERSION\" \"1.0\"\r\n"+
		"\"STARTTLS\"\r\n"+
		"OK \"Sora\" ManageSieve server ready.\r\n")
	want := map[string]string{
		"IMPLEMENTATION": `Example "Sieve" 1.0`,
		"NOTIFY":         "xmpp mailto",
		"VERSION":        "1.0",
		"STARTTLS":       "",
	}
	if got := c.Capabilities(); !reflect.DeepEqual(got, want) {
		t.Errorf("capabilities %q, want %q", got, want)
	}
}

// A literal in a capability takes the checks a script's does.
func TestGreetingRefusesALiteralItCannotRead(t *testing.T) {
	for _, header := range []string{"{5", "{-1}", "{9223372036854775807}"} {
		client, server := net.Pipe()
		go server.Write([]byte("\"IMPLEMENTATION\" " + header + "\r\nhello\r\nOK\r\n"))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if c, err := managesieveclient.NewClient(ctx, client, managesieveclient.Options{}); err == nil {
			t.Errorf("%s: read as a capability: %q", header, c.Capabilities())
		}
		cancel()
		client.Close()
		server.Close()
	}
}

// readsConn hands out its reads in turn: data, or an error for one read, as a
// read that timed out returns before the server's late answer. Writes are
// taken and dropped.
type readsConn struct {
	net.Conn // nil: only the methods below are called
	reads    []any
}

func (s *readsConn) Read(p []byte) (int, error) {
	if len(s.reads) == 0 {
		return 0, io.EOF
	}
	if err, ok := s.reads[0].(error); ok {
		s.reads = s.reads[1:]
		return 0, err
	}
	data := s.reads[0].(string)
	n := copy(p, data)
	if n == len(data) {
		s.reads = s.reads[1:]
	} else {
		s.reads[0] = data[n:]
	}
	return n, nil
}

func (s *readsConn) Write(p []byte) (int, error)      { return len(p), nil }
func (s *readsConn) Close() error                     { return nil }
func (s *readsConn) SetDeadline(time.Time) error      { return nil }
func (s *readsConn) SetReadDeadline(time.Time) error  { return nil }
func (s *readsConn) SetWriteDeadline(time.Time) error { return nil }

// A failed read of the rest of a literal's line fails the response: the
// rest, arriving late, is not taken for the next line.
func TestAFailedReadAfterALiteralFailsTheResponse(t *testing.T) {
	timedOut := errors.New("i/o timeout")

	c, err := managesieveclient.NewClient(context.Background(), &readsConn{reads: []any{"OK\r\n", "{5}\r\nhello", timedOut, " ACTIVE\r\nOK\r\n"}}, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if scripts, err := c.ListScripts(context.Background()); !errors.Is(err, timedOut) {
		t.Errorf("listed %+v, %v; want the failed read's error", scripts, err)
	}

	_, err = managesieveclient.NewClient(context.Background(), &readsConn{reads: []any{"\"IMPLEMENTATION\" {5}\r\nhello", timedOut, "\r\nOK\r\n"}}, managesieveclient.Options{})
	if !errors.Is(err, timedOut) {
		t.Errorf("greeting read with %v; want the failed read's error", err)
	}
}

// A line is read up to MaxLineLength. One without end is refused once past
// it, not read on, and the connection is closed.
func TestALineIsBounded(t *testing.T) {
	const limit = 1 << 16
	long := strings.Repeat("x", limit-len(`OK (X-TEST )`))
	c, ctx, _ := scripted(t, managesieveclient.Options{MaxLineLength: limit}, "OK\r\n", "OK (X-TEST "+long+")\r\n")
	if err := c.Noop(ctx); err != nil {
		t.Errorf("a line at the bound: %v", err)
	}

	client, server := net.Pipe()
	defer client.Close()
	sent := make(chan int, 1)
	go func() {
		server.Write([]byte("OK\r\n"))
		go bufio.NewReader(server).ReadString('\n')
		chunk := []byte(strings.Repeat("x", 4096))
		total := 0
		for total < 64*limit {
			n, err := server.Write(chunk)
			total += n
			if err != nil {
				break
			}
		}
		sent <- total
		server.Close()
	}()
	c, err := managesieveclient.NewClient(ctx, client, managesieveclient.Options{MaxLineLength: limit})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Noop(ctx); err == nil {
		t.Error("a line without end was read")
	}
	if total := <-sent; total >= 64*limit {
		t.Errorf("read all %d octets of a line without end", total)
	}
}

// A quoted string is bounded by MaxStringSize once its escapes are undone,
// not by MaxLineLength, wherever the server sends one: a capability's value,
// the reason for a NO, the text of warnings. The line limit keeps its
// default.
func TestAQuotedStringIsBoundedByMaxStringSizeNotTheLineLimit(t *testing.T) {
	extensions := strings.TrimSpace(strings.Repeat("fileinto ", 2000))
	reason := strings.Repeat(`line 1: "x" is not a command\`, 3000)
	warning := strings.Repeat("line 2: deprecated; ", 1000)
	var warnings []string
	c, ctx, _ := scripted(t, managesieveclient.Options{
		OnWarning: func(text string) { warnings = append(warnings, text) },
	}, `"SIEVE" `+quotedLine(extensions)+"OK\r\n",
		"NO "+quotedLine(reason), "OK (WARNINGS) "+quotedLine(warning), "OK\r\n")
	if got := c.Capabilities()["SIEVE"]; got != extensions {
		t.Errorf("SIEVE capability of %d octets, want %d", len(got), len(extensions))
	}
	if err := refusal(t, c.PutScript(ctx, "main", "x;"), ""); err.Message != reason {
		t.Errorf("reason of %d octets, want %d", len(err.Message), len(reason))
	}
	if err := c.CheckScript(ctx, "keep;"); err != nil {
		t.Fatalf("OK (WARNINGS) with a long quoted text: %v", err)
	}
	if len(warnings) != 1 || warnings[0] != warning {
		t.Errorf("warnings = %d, want the one of %d octets", len(warnings), len(warning))
	}
	if err := c.Noop(ctx); err != nil {
		t.Errorf("the next command: %v", err)
	}
}

// What is outside quoted strings stays bounded by MaxLineLength, and the
// quoted strings of a line by MaxStringSize: one past it, quoted strings
// without end, and text without end are not read to the end of the line.
func TestALineOfQuotedStringsIsBounded(t *testing.T) {
	const maxLine, maxString = 1 << 10, 1 << 12
	for _, tc := range []struct{ name, prefix, unit string }{
		{"one string without end", `NO "`, "x"},
		{"one string of escapes without end", `NO "`, `\\`},
		{"strings without end", `NO (X-TEST `, `"` + strings.Repeat("x", 1000) + `" `},
		{"empty strings without end", `NO (X-TEST `, `"" `},
		{"text without end", `NO `, "x"},
		{"text between strings", `NO (X-TEST "x" `, "x"},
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
				for total < 1<<20 {
					n, err := server.Write([]byte(strings.Repeat(tc.unit, 64)))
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
				MaxLineLength: maxLine, MaxStringSize: maxString,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Noop(ctx); err == nil {
				t.Error("a line without end was read")
			}
			if total := <-sent; total > maxLine+2*maxString+8<<10 {
				t.Errorf("read %d octets of a line without end", total)
			}
		})
	}
}

// A script sent quoted is read however short the line limit.
func TestGetScriptReadsAQuotedScriptPastTheLineLimit(t *testing.T) {
	script := strings.Repeat(`"\`, 1<<14)
	c, ctx, _ := scripted(t, managesieveclient.Options{MaxLineLength: 64, MaxStringSize: len(script)}, "OK\r\n",
		quotedLine(script)+"OK\r\n")
	if got, err := c.GetScript(ctx, "quoted"); err != nil || got != script {
		t.Fatalf("read %d octets, %v; want the %d of the script", len(got), err, len(script))
	}
}

// The trace shows the exchange, but not the credentials, nor the octets of a
// literal either way.
func TestTraceLeavesOutCredentialsAndLiterals(t *testing.T) {
	var trace bytes.Buffer
	c, ctx, _ := scripted(t, managesieveclient.Options{Debug: &trace}, "\"SIEVE\" \"fileinto\"\r\nOK\r\n",
		"OK\r\n", "OK\r\n", "{14}\r\nsecret script;\r\nOK\r\n", "\"wire-active\" ACTIVE\r\nOK\r\n")
	if err := c.AuthenticatePlain(ctx, "", "ada@example.com", "pass"); err != nil {
		t.Fatal(err)
	}
	if err := c.PutScript(ctx, "main", "private rules;"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetScript(ctx, "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListScripts(ctx); err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`S: "SIEVE" "fileinto"`,
		`S: OK`,
		`C: AUTHENTICATE "PLAIN" [REDACTED]`,
		`S: OK`,
		`C: PUTSCRIPT "main" {14+}`,
		`C: [14 octets]`,
		`S: OK`,
		`C: GETSCRIPT "main"`,
		`S: {14}`,
		`S: [14 octets]`,
		`S: `,
		`S: OK`,
		`C: LISTSCRIPTS`,
		`S: "wire-active" ACTIVE`,
		`S: OK`,
	}, "\n") + "\n"
	if got := trace.String(); got != want {
		t.Errorf("trace:\n%s\nwant:\n%s", got, want)
	}
}

// Long SASL PLAIN credentials that exceed the RFC 5804 1024-octet quoted
// limit go as a non-synchronizing literal and remain redacted in Debug traces.
func TestAuthenticatePlainLongSecretUsesLiteralAndRedactsTrace(t *testing.T) {
	password := strings.Repeat("p", 800)
	enc := base64.StdEncoding.EncodeToString([]byte("\x00ada@example.com\x00" + password))
	var trace bytes.Buffer
	c, ctx, sent := scripted(t, managesieveclient.Options{Debug: &trace}, "OK\r\n", "OK\r\n")
	if err := c.AuthenticatePlain(ctx, "", "ada@example.com", password); err != nil {
		t.Fatal(err)
	}
	wantWire := fmt.Sprintf("AUTHENTICATE \"PLAIN\" {%d+}\r\n%s\r\n", len(enc), enc)
	if got := <-sent; got != wantWire {
		t.Errorf("sent %q, want %q", got, wantWire)
	}
	wantTrace := "S: OK\nC: AUTHENTICATE \"PLAIN\" [REDACTED]\nS: OK\n"
	if got := trace.String(); got != wantTrace {
		t.Errorf("trace:\n%s\nwant:\n%s", got, wantTrace)
	}
}
