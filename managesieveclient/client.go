// Package managesieveclient is a ManageSieve (RFC 5804) client. It connects,
// upgrades with STARTTLS, authenticates with SASL PLAIN, and manages the
// account's scripts: ListScripts, GetScript, PutScript, CheckScript,
// SetActive, DeleteScript, RenameScript and HaveSpace.
//
// A proxy front-end can instead take over the connection once authenticated:
// Conn and Reader give the raw connection and its buffered reader, to relay
// bytes between the downstream client and this upstream connection.
//
// All network operations honour both the deadline and the cancellation of
// the context passed to them: a deadline is applied to the socket, and a
// cancellation forces the in-flight read/write to unblock immediately. Line
// reads are bounded by Options.MaxLineLength, capability blocks by
// Options.MaxCapabilityLines, and every string the server sends by
// Options.MaxStringSize.
//
// A command that fails in any way but a NO from the server leaves the client
// out of step with it: the reply may be partly read, or still on its way. The
// client then closes the connection, and every later command returns the
// error that closed it. A cancelled context does the same.
//
// A Client is not safe for concurrent use.
package managesieveclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Options configures a Client.
type Options struct {
	// TLSConfig, when set, enables TLS. With STARTTLS false the connection is
	// TLS from the start (implicit TLS). With STARTTLS true the client
	// connects in plaintext, reads the greeting, issues STARTTLS and
	// upgrades (re-reading the post-TLS capability block).
	TLSConfig *tls.Config

	// STARTTLS selects the STARTTLS upgrade path (see TLSConfig).
	STARTTLS bool

	// MaxLineLength bounds a single response line, so a server that never
	// sends a newline cannot grow the read buffer without limit. Default 8192.
	MaxLineLength int

	// MaxCapabilityLines bounds the total number of lines accepted in a
	// greeting or CAPABILITY block (including the terminating OK line), so a
	// misbehaving server cannot grow the result without limit. Default 64.
	MaxCapabilityLines int

	// MaxStringSize bounds the decoded length of a string the server sends:
	// a script GetScript reads, a script name, a capability value, the text
	// of a response. A literal longer than this is refused before any of its
	// octets are read. Default 1 MiB.
	MaxStringSize int

	// MaxScripts bounds the number of scripts ListScripts accepts. Default
	// 1024.
	MaxScripts int

	// Dialer, when set, establishes the TCP connection. Use it to bind a
	// source address, set keep-alive, emit PROXY-protocol via a custom
	// DialContext, etc. Default: &net.Dialer{}.
	Dialer *net.Dialer

	// Debug, when set, receives a trace of the exchange, one Write for each
	// line: "C: " and the line for one sent, "S: " and the line for one
	// received. The credentials AuthenticatePlain sends are traced as
	// [REDACTED], and the octets of a literal, sent or received, as their
	// number. A line sent with Cmd is traced as it is.
	Debug io.Writer
}

// Client is a ManageSieve client connection.
type Client struct {
	conn       net.Conn
	reader     *bufio.Reader
	writer     *bufio.Writer
	maxLine    int
	maxCaps    int
	maxString  int
	maxScripts int
	debug      io.Writer
	caps       map[string]string
	greeting   string

	// err is set once the connection is closed: the error that closed it,
	// returned by every later command.
	err error

	// deadlineMu serialises per-operation deadline arming against the
	// guard's cancellation poisoning: once poisoned is set, no later arm may
	// resurrect a live deadline, or a read/write racing with the
	// cancellation could block until the (possibly distant) ctx deadline.
	deadlineMu sync.Mutex
	poisoned   bool
}

// ProtocolError reports a response other than the one expected: a NO or a BYE,
// or a line that is no response to the command at all.
type ProtocolError struct {
	// Response is the offending server response line.
	Response string

	// Status is "NO" or "BYE", or "" for a line that is not a status
	// response.
	Status string

	// Code is the name of the response code (RFC 5804 §1.3), upper-cased,
	// such as "NONEXISTENT", "TRYLATER" or "QUOTA/MAXSIZE"; "" for none.
	Code string

	// Message is the human-readable text of the response, unquoted, and read
	// from its literal when the server sent one; "" for none.
	Message string
}

func (e *ProtocolError) Error() string {
	if e.Status == "" {
		return "managesieveclient: unexpected response: " + e.Response
	}
	s := "managesieveclient: " + e.Status
	if e.Code != "" {
		s += " (" + e.Code + ")"
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	return s
}

// isNo reports whether err is a NO the server completed: the one failure
// that leaves the session usable.
func isNo(err error) bool {
	var perr *ProtocolError
	return errors.As(err, &perr) && perr.Status == "NO"
}

// Dial connects to addr, completes the greeting (and, when configured, the
// implicit-TLS handshake or STARTTLS upgrade). The returned Client is ready
// for AuthenticatePlain before hand-off to a relay.
func Dial(ctx context.Context, addr string, opts Options) (*Client, error) {
	dialer := opts.Dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}

	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return NewClient(ctx, rawConn, opts)
}

// NewClient wraps an established connection (e.g. one that already carried a
// PROXY protocol header) and completes the greeting and any TLS upgrade, as
// Dial does.
func NewClient(ctx context.Context, rawConn net.Conn, opts Options) (*Client, error) {
	maxLine := opts.MaxLineLength
	if maxLine <= 0 {
		maxLine = 8192
	}
	maxCaps := opts.MaxCapabilityLines
	if maxCaps <= 0 {
		maxCaps = 64
	}
	maxString := opts.MaxStringSize
	if maxString <= 0 {
		maxString = 1 << 20
	}
	maxScripts := opts.MaxScripts
	if maxScripts <= 0 {
		maxScripts = 1024
	}

	conn := rawConn

	// Implicit TLS: wrap before reading the greeting.
	if opts.TLSConfig != nil && !opts.STARTTLS {
		tconn := tls.Client(rawConn, opts.TLSConfig)
		if dl, ok := ctx.Deadline(); ok {
			_ = tconn.SetDeadline(dl)
		}
		if err := tconn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		conn = tconn
	}

	c := &Client{
		conn:       conn,
		reader:     bufio.NewReader(conn),
		writer:     bufio.NewWriter(conn),
		maxLine:    maxLine,
		maxCaps:    maxCaps,
		maxString:  maxString,
		maxScripts: maxScripts,
		debug:      opts.Debug,
	}

	// Make the greeting read and any STARTTLS upgrade interruptible by ctx
	// cancellation (the deadline, when set, is applied per read/write).
	stop := c.guard(ctx)
	defer stop()

	if err := c.readCapabilityBlock(ctx); err != nil {
		conn.Close()
		return nil, err
	}

	// STARTTLS upgrade path.
	if opts.TLSConfig != nil && opts.STARTTLS {
		if err := c.startTLS(ctx, opts.TLSConfig); err != nil {
			conn.Close()
			return nil, err
		}
	}

	return c, nil
}

// Greeting returns the greeting's final OK line (from the most recent
// capability block — post-TLS when STARTTLS was used).
func (c *Client) Greeting() string { return c.greeting }

// Capabilities returns the capabilities advertised in the most recent
// greeting/CAPABILITY block, keyed by upper-cased name (e.g. "SIEVE", "SASL",
// "IMPLEMENTATION"). Valueless capabilities (e.g. "STARTTLS") map to "".
func (c *Client) Capabilities() map[string]string {
	out := make(map[string]string, len(c.caps))
	for k, v := range c.caps {
		out[k] = v
	}
	return out
}

// Conn returns the underlying net.Conn. After authentication, the caller
// typically clears deadlines (conn.SetDeadline(time.Time{})) and relays bytes
// between this conn and the downstream client.
func (c *Client) Conn() net.Conn { return c.conn }

// Reader returns the buffered reader over the connection. It may already hold
// bytes read ahead from the server; a relay must drain it before reading the
// raw conn so no server data is lost.
func (c *Client) Reader() *bufio.Reader { return c.reader }

// Close closes the underlying connection. It returns nil when the client
// closed it already, after a command that left it out of step.
func (c *Client) Close() error {
	if c.err != nil {
		return nil
	}
	c.err = net.ErrClosed
	return c.conn.Close()
}

// SetDeadline sets the read/write deadline on the underlying connection. Pass
// the zero Time to clear deadlines before entering a relay.
func (c *Client) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

// Capability issues CAPABILITY and returns the refreshed capability map.
func (c *Client) Capability(ctx context.Context) (map[string]string, error) {
	err := c.do(ctx, func() error {
		if err := c.send(ctx, newCommand("CAPABILITY")); err != nil {
			return err
		}
		return c.readCapabilityBlock(ctx)
	})
	if err != nil {
		return nil, err
	}
	return c.Capabilities(), nil
}

// StartTLS upgrades the connection with STARTTLS (RFC 5804 §2.2) and reads
// the capabilities the server advertises over TLS, which replace those it
// advertised before. The server's certificate is verified as cfg says. Use
// it to upgrade only when the greeting offers STARTTLS; Options.STARTTLS
// upgrades on every connection.
func (c *Client) StartTLS(ctx context.Context, cfg *tls.Config) error {
	return c.do(ctx, func() error { return c.startTLS(ctx, cfg) })
}

// AuthenticatePlain authenticates with SASL PLAIN, sending the initial
// response on the AUTHENTICATE line. identity may be empty (the common case);
// a proxy impersonating a user via master credentials passes the target user
// as identity. Credentials the server refuses are a *ProtocolError with
// Status "NO".
func (c *Client) AuthenticatePlain(ctx context.Context, identity, username, password string) error {
	payload := identity + "\x00" + username + "\x00" + password
	enc := base64.StdEncoding.EncodeToString([]byte(payload))
	return c.simple(ctx, newCommand(`AUTHENTICATE "PLAIN"`).secret(enc))
}

// Cmd sends a single command line and returns the server's single-line
// response verbatim (including "OK"/"NO"/"BYE"). It does not read
// capability blocks or literals; use Reader for those.
func (c *Client) Cmd(ctx context.Context, line string) (string, error) {
	if c.err != nil {
		return "", c.err
	}
	defer c.guard(ctx)()
	if err := c.writeCmd(ctx, line); err != nil {
		return "", err
	}
	return c.readLine(ctx)
}

// Logout sends LOGOUT and expects "OK".
func (c *Client) Logout(ctx context.Context) error {
	return c.simple(ctx, newCommand("LOGOUT"))
}

// --- internal helpers ---

// do runs exchange, one command and its answer, bounded by ctx. Any failure
// but a NO the server completed closes the connection: the client is out of
// step with the server, and later commands return the error.
func (c *Client) do(ctx context.Context, exchange func() error) error {
	if c.err != nil {
		return c.err
	}
	defer c.guard(ctx)()
	err := exchange()
	if err != nil && !isNo(err) {
		c.fail(err)
	}
	return err
}

// fail closes the connection after err.
func (c *Client) fail(err error) {
	c.err = fmt.Errorf("managesieveclient: connection closed after an earlier error: %w", err)
	c.conn.Close()
}

// trace writes one line to Options.Debug.
func (c *Client) trace(prefix, line string) {
	if c.debug != nil {
		c.debug.Write([]byte(prefix + line + "\n"))
	}
}

// guard makes the current operation interruptible by ctx *cancellation* (a
// ctx *deadline* is already applied to the socket by readLine/writeCmd): if
// ctx is cancelled while the operation is in flight, the connection deadline
// is forced into the past, unblocking any blocked read or write with a
// timeout error. The returned stop function must be called when the
// operation completes; nesting guards is harmless.
//
// The conn is captured at guard creation: even after a STARTTLS upgrade,
// poisoning the deadline of the underlying conn unblocks reads on the TLS
// layer above it.
func (c *Client) guard(ctx context.Context) (stop func()) {
	if ctx == nil || ctx.Done() == nil {
		return func() {}
	}
	conn := c.conn
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			c.deadlineMu.Lock()
			select {
			case <-done:
				// The operation already completed: a cancellation arriving
				// afterwards (e.g. a deferred cancel) must not poison the
				// connection for subsequent operations.
			default:
				// Poison, don't just poke: readLine/writeCmd re-arm the
				// deadline from ctx.Deadline(), and an arm racing with this
				// poke would otherwise resurrect a live deadline.
				c.poisoned = true
				_ = conn.SetDeadline(time.Now().Add(-time.Second))
			}
			c.deadlineMu.Unlock()
		case <-done:
		}
	}()
	return func() {
		// Taking the mutex orders this stop against an in-flight poke: after
		// stop returns, either the poke has fully landed (cancelled mid-op)
		// or it will observe done closed and skip.
		c.deadlineMu.Lock()
		close(done)
		c.deadlineMu.Unlock()
	}
}

// armReadDeadline applies ctx's deadline to reads unless the connection has
// been poisoned by a cancellation, in which case the expired deadline stays.
func (c *Client) armReadDeadline(ctx context.Context) {
	dl, ok := ctx.Deadline()
	if !ok {
		return
	}
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.poisoned {
		return
	}
	_ = c.conn.SetReadDeadline(dl)
}

// armWriteDeadline is armReadDeadline's write-side counterpart.
func (c *Client) armWriteDeadline(ctx context.Context) {
	dl, ok := ctx.Deadline()
	if !ok {
		return
	}
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if c.poisoned {
		return
	}
	_ = c.conn.SetWriteDeadline(dl)
}

func (c *Client) startTLS(ctx context.Context, cfg *tls.Config) error {
	if err := c.send(ctx, newCommand("STARTTLS")); err != nil {
		return err
	}
	if err := c.readDone(ctx); err != nil {
		return err
	}

	tconn := tls.Client(c.conn, cfg)
	if dl, ok := ctx.Deadline(); ok {
		_ = tconn.SetDeadline(dl)
	}
	if err := tconn.HandshakeContext(ctx); err != nil {
		return err
	}
	c.conn = tconn
	// Fresh reader/writer over the TLS conn; any plaintext buffered after the
	// OK response is discarded (guards against STARTTLS response injection).
	c.reader = bufio.NewReader(tconn)
	c.writer = bufio.NewWriter(tconn)

	// RFC 5804 §2.2: the server re-issues the capability block after TLS.
	return c.readCapabilityBlock(ctx)
}

// readCapabilityBlock consumes a capability listing terminated by an OK line
// (the greeting, a CAPABILITY response, or the post-STARTTLS re-issue),
// replacing the stored capability map.
func (c *Client) readCapabilityBlock(ctx context.Context) error {
	caps := make(map[string]string)
	for i := 0; ; i++ {
		if i >= c.maxCaps {
			return errors.New("managesieveclient: capability block too long")
		}
		line, err := c.readLine(ctx)
		if err != nil {
			return err
		}
		if isStatusLine(line) {
			if err := c.readStatus(ctx, line); err != nil {
				return err
			}
			c.caps = caps
			c.greeting = line
			return nil
		}
		name, value, err := c.readCapability(ctx, line)
		if err != nil {
			return err
		}
		if name != "" {
			caps[strings.ToUpper(name)] = value
		}
	}
}

func (c *Client) writeCmd(ctx context.Context, line string) error {
	c.trace("C: ", line)
	c.armWriteDeadline(ctx)
	if _, err := c.writer.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return c.writer.Flush()
}

func (c *Client) readLine(ctx context.Context) (string, error) {
	return c.readLineLimit(ctx, c.maxLine)
}

// readLineLimit reads a line of at most limit octets, without its line
// break.
func (c *Client) readLineLimit(ctx context.Context, limit int) (string, error) {
	c.armReadDeadline(ctx)
	var line []byte
	for {
		chunk, isPrefix, err := c.reader.ReadLine()
		if err != nil {
			return "", err
		}
		if len(line)+len(chunk) > limit {
			return "", errors.New("managesieveclient: response line too long")
		}
		line = append(line, chunk...)
		if !isPrefix {
			break
		}
	}
	c.trace("S: ", string(line))
	return string(line), nil
}

// isStatus reports whether line is a status response with the given code
// ("OK", "NO", "BYE") as a distinct token, not merely a capability whose name
// begins with those letters (e.g. "NOTIFY" must not be read as a "NO"
// response). A status line is the bare code, or the code followed by a space
// or a response-code parenthesis.
func isStatus(line, code string) bool {
	return line == code ||
		strings.HasPrefix(line, code+" ") ||
		strings.HasPrefix(line, code+"(") ||
		strings.HasPrefix(line, code+" (")
}
