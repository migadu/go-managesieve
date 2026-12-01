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
// Options.MaxCapabilityLines, every string the server sends by
// Options.MaxStringSize, and all it sends in answer to one command by
// Options.MaxResponseBytes.
//
// A server BYE, an I/O or framing error, or a cancelled context closes the
// connection. Every later command returns the error that closed it. A complete
// NO or a GETSCRIPT response that returns ErrNoScript leaves the session usable.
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
	"math"
	"net"
	"strings"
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

	// MaxLineLength bounds a response line but for its quoted strings, so a
	// server that never sends a newline cannot grow the read buffer without
	// limit. A quoted string is bounded by MaxStringSize instead, and the
	// quoted strings of a line take at most 2 × MaxStringSize octets
	// between them, as many as one string with every octet escaped. Default
	// 8192.
	MaxLineLength int

	// MaxCapabilityLines bounds the total number of lines accepted in a
	// greeting or CAPABILITY block (including the terminating OK line), so a
	// misbehaving server cannot grow the result without limit. Default 64.
	MaxCapabilityLines int

	// MaxStringSize bounds the decoded length of a string the server sends:
	// a script GetScript reads, a script name, a capability value, the text
	// of a response. A literal longer than this is refused before any of its
	// octets are read, and a quoted one as soon as it is past it, however
	// long its line. Default 1 MiB.
	MaxStringSize int

	// MaxScripts bounds the number of scripts ListScripts accepts. Default
	// 1024.
	MaxScripts int

	// MaxResponseBytes bounds the octets read in one exchange: all a server
	// sends in answer to one command, its lines, literals and capability
	// lines together. The greeting is one exchange; so is the answer to
	// STARTTLS, and so are the capabilities the server sends once TLS is
	// set up. The TLS handshake, which crypto/tls bounds, is not counted:
	// the octets are counted as the protocol reads them. A server that sends
	// more is not read on: the client closes the connection, with an error
	// that wraps ErrResponseTooLarge. Default 2 × MaxStringSize + 64 KiB,
	// room for the longest script a server can send, quoted with every
	// octet escaped, and the lines around it.
	MaxResponseBytes int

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

	// OnWarning receives the text of a successful (WARNINGS) response.
	// It runs synchronously during the operation and must not call back
	// into the Client.
	OnWarning func(message string)
}

// Client is a ManageSieve client connection.
type Client struct {
	conn        net.Conn
	src         *exchangeReader // what reader reads from
	reader      *bufio.Reader
	writer      *bufio.Writer
	maxLine     int
	maxCaps     int
	maxString   int
	maxScripts  int
	maxResponse int
	debug       io.Writer
	onWarning   func(string)
	caps        map[string]string
	greeting    string

	// err is set once the connection is closed: the error that closed it,
	// returned by every later command.
	err error

	// deadline is the persistent deadline set by SetDeadline. Operations may
	// temporarily shorten it to honour their context.
	deadline time.Time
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

// ErrResponseTooLarge reports an exchange in which the server sent more than
// Options.MaxResponseBytes. The client stops reading and closes the
// connection.
var ErrResponseTooLarge = errors.New("managesieveclient: response exceeds MaxResponseBytes")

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
	maxResponse := opts.MaxResponseBytes
	if maxResponse <= 0 {
		maxResponse = math.MaxInt
		if maxString <= (math.MaxInt-64<<10)/2 {
			maxResponse = 2*maxString + 64<<10
		}
	}

	conn := rawConn
	var implicitTLS *tls.Conn
	if opts.TLSConfig != nil && !opts.STARTTLS {
		implicitTLS = tls.Client(rawConn, opts.TLSConfig)
		conn = implicitTLS
	}

	c := &Client{
		conn:        conn,
		writer:      bufio.NewWriter(conn),
		maxLine:     maxLine,
		maxCaps:     maxCaps,
		maxString:   maxString,
		maxScripts:  maxScripts,
		maxResponse: maxResponse,
		debug:       opts.Debug,
		onWarning:   opts.OnWarning,
	}
	c.readFrom(conn)

	err := c.runExchange(ctx, func() error {
		if implicitTLS != nil {
			if err := implicitTLS.HandshakeContext(ctx); err != nil {
				return err
			}
		}
		if err := c.readCapabilityBlock(); err != nil {
			return err
		}
		if opts.TLSConfig != nil && opts.STARTTLS {
			return c.startTLS(ctx, opts.TLSConfig)
		}
		return nil
	})
	if err != nil {
		rawConn.Close()
		return nil, err
	}

	return c, nil
}

// Greeting returns the greeting's final OK line (from the most recent
// capability block — post-TLS when STARTTLS was used).
func (c *Client) Greeting() string { return c.greeting }

// Capabilities returns the capabilities advertised in the most recent
// greeting/CAPABILITY block, keyed by upper-cased name (e.g. "SIEVE", "SASL",
// "IMPLEMENTATION"). Valueless capabilities (e.g. "STARTTLS") map to "". A
// capability sent with a string for each item of its list, as some servers
// send NOTIFY's methods, maps to the items joined with a space, as RFC 5804
// sends them in one string.
func (c *Client) Capabilities() map[string]string {
	out := make(map[string]string, len(c.caps))
	for k, v := range c.caps {
		out[k] = v
	}
	return out
}

// Conn returns the underlying net.Conn. A caller may take it over after
// authentication to relay bytes between this conn and the downstream client.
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

// SetDeadline sets a persistent read/write deadline. An operation with an
// earlier context deadline uses that deadline until it finishes. Pass the
// zero Time to clear the persistent deadline.
func (c *Client) SetDeadline(t time.Time) error {
	if err := c.conn.SetDeadline(t); err != nil {
		return err
	}
	c.deadline = t
	return nil
}

// Capability issues CAPABILITY and returns the refreshed capability map.
func (c *Client) Capability(ctx context.Context) (map[string]string, error) {
	err := c.do(ctx, func() error {
		if err := c.send(newCommand("CAPABILITY")); err != nil {
			return err
		}
		return c.readCapabilityBlock()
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
//
// RFC 5804 §2.1 has a server send its capabilities again only once a SASL
// security layer is set up, which PLAIN never sets up; some servers send them
// anyway, before the OK. Such lines are read as a capability block is, within
// Options.MaxCapabilityLines, and on OK they replace Capabilities.
func (c *Client) AuthenticatePlain(ctx context.Context, identity, username, password string) error {
	payload := identity + "\x00" + username + "\x00" + password
	enc := base64.StdEncoding.EncodeToString([]byte(payload))
	return c.do(ctx, func() error {
		if err := c.send(newCommand(`AUTHENTICATE "PLAIN"`).secret(enc)); err != nil {
			return err
		}
		caps, lines, status, err := c.readCapabilities()
		if err != nil {
			return err
		}
		if err := c.readStatus(status); err != nil {
			return err
		}
		if lines > 0 {
			c.caps = caps
		}
		return nil
	})
}

// Cmd sends a single command line and returns the server's single-line
// response verbatim (including "OK"/"NO"/"BYE"). It does not read
// capability blocks or literals; use Reader for those.
func (c *Client) Cmd(ctx context.Context, line string) (string, error) {
	var response string
	err := c.do(ctx, func() error {
		if err := c.writeCmd(line); err != nil {
			return err
		}
		var err error
		response, err = c.readLine()
		return err
	})
	if err != nil {
		return "", err
	}
	return response, nil
}

// Logout sends LOGOUT and expects "OK". Quit ends a session without waiting
// for it.
func (c *Client) Logout(ctx context.Context) error {
	return c.simple(ctx, newCommand("LOGOUT"))
}

// Quit ends the session: it sends LOGOUT (RFC 5804 §2.3), traced as any
// command is, and closes the connection without reading the server's answer,
// so a server slow to answer, or one that never does, holds up nothing. ctx
// bounds the write. Quit returns the error that kept LOGOUT from being sent,
// if any; the connection is closed either way. Once the connection is closed,
// by Close or after an error, Quit sends nothing and returns nil.
func (c *Client) Quit(ctx context.Context) error {
	if c.err != nil {
		return nil
	}
	err := c.runExchange(ctx, func() error { return c.send(newCommand("LOGOUT")) })
	if closeErr := c.Close(); err == nil {
		err = closeErr
	}
	return err
}

// --- internal helpers ---

// do runs exchange, one command and its answer, bounded by ctx. Any failure
// but a NO the server completed closes the connection: the client is out of
// step with the server, and later commands return the error.
func (c *Client) do(ctx context.Context, exchange func() error) error {
	if c.err != nil {
		return c.err
	}
	err := c.runExchange(ctx, exchange)
	if err != nil && !isNo(err) {
		c.fail(err)
	}
	return err
}

// runExchange owns socket deadlines for the duration of one exchange. Stop
// and join the cancellation callback before restoring the persistent deadline.
func (c *Client) runExchange(ctx context.Context, exchange func() error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn := c.conn
	deadline, hasDeadline := ctx.Deadline()
	temporary := hasDeadline && (c.deadline.IsZero() || deadline.Before(c.deadline))
	if temporary {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	c.src.left = c.maxResponse
	stop := c.guard(ctx)
	defer func() {
		c.src.left = -1
		stop()
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		} else if temporary && (err == nil || isNo(err)) {
			// A server can close immediately after the final reply to LOGOUT.
			// Some transports then refuse SetDeadline even though the reply
			// was received in full.
			if restoreErr := conn.SetDeadline(c.deadline); restoreErr != nil &&
				!errors.Is(restoreErr, net.ErrClosed) && !errors.Is(restoreErr, io.ErrClosedPipe) {
				err = restoreErr
			}
		}
	}()
	return exchange()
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

// guard interrupts blocked I/O when ctx is cancelled. For STARTTLS the
// captured connection remains the underlying transport after the upgrade.
func (c *Client) guard(ctx context.Context) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	conn := c.conn
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func (c *Client) startTLS(ctx context.Context, cfg *tls.Config) error {
	c.src.left = c.maxResponse
	if err := c.send(newCommand("STARTTLS")); err != nil {
		return err
	}
	if err := c.readDone(); err != nil {
		return err
	}

	tconn := tls.Client(c.conn, cfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return err
	}
	c.conn = tconn
	// Fresh reader/writer over the TLS conn; any plaintext buffered after the
	// OK response is discarded (guards against STARTTLS response injection).
	// The capabilities sent over TLS are an exchange of their own.
	c.readFrom(tconn)
	c.src.left = c.maxResponse
	c.writer = bufio.NewWriter(tconn)

	// RFC 5804 §2.2: the server re-issues the capability block after TLS.
	return c.readCapabilityBlock()
}

// readCapabilityBlock consumes a capability listing terminated by an OK line
// (the greeting, a CAPABILITY response, or the post-STARTTLS re-issue),
// replacing the stored capability map.
func (c *Client) readCapabilityBlock() error {
	caps, _, status, err := c.readCapabilities()
	if err != nil {
		return err
	}
	if err := c.readStatus(status); err != nil {
		return err
	}
	c.caps = caps
	c.greeting = status
	return nil
}

// readCapabilities reads capability lines up to the status response that
// ends them, at most MaxCapabilityLines lines with it. It returns the
// capabilities, the number of lines before the status response, and the
// status response's line, for the caller to read.
func (c *Client) readCapabilities() (caps map[string]string, lines int, status string, err error) {
	caps = make(map[string]string)
	for ; ; lines++ {
		if lines >= c.maxCaps {
			return nil, 0, "", errors.New("managesieveclient: capability block too long")
		}
		line, err := c.readLine()
		if err != nil {
			return nil, 0, "", err
		}
		if isStatusLine(line) {
			return caps, lines, line, nil
		}
		name, value, err := c.readCapability(line)
		if err != nil {
			return nil, 0, "", err
		}
		if name != "" {
			caps[strings.ToUpper(name)] = value
		}
	}
}

// readFrom has the client read conn, through an exchangeReader that is not
// counting until an exchange starts.
func (c *Client) readFrom(conn net.Conn) {
	c.src = &exchangeReader{conn: conn, limit: c.maxResponse, left: -1}
	c.reader = bufio.NewReader(c.src)
}

// exchangeReader reads from the connection at most left octets more, while
// an exchange runs, and fails once they are read: the server has sent more
// than Options.MaxResponseBytes. It reads what the protocol does, so a TLS
// handshake is not counted. Between exchanges, left is negative and
// exchangeReader counts nothing, for a relay that reads on after a hand-off.
type exchangeReader struct {
	conn  net.Conn
	limit int
	left  int
}

func (r *exchangeReader) Read(p []byte) (int, error) {
	if r.left < 0 {
		return r.conn.Read(p)
	}
	if r.left == 0 {
		return 0, fmt.Errorf("%w: the server sent more than %d octets", ErrResponseTooLarge, r.limit)
	}
	if len(p) > r.left {
		p = p[:r.left]
	}
	n, err := r.conn.Read(p)
	r.left -= n
	return n, err
}

func (c *Client) writeCmd(line string) error {
	c.trace("C: ", line)
	if _, err := c.writer.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return c.writer.Flush()
}

// readLine reads a line, excluding its line end: an LF, and the CR before it
// when there is one, as some servers end their lines without. Its octets
// outside quoted strings, the quotes included, are bounded by MaxLineLength.
// Each quoted string is bounded by MaxStringSize once its escapes are undone,
// as readQuoted undoes them, and all of them together by 2 × MaxStringSize
// octets as sent. readLine takes every quote for a string's delimiter, which
// the parser may not: however the parser reads the line, it is no longer than
// MaxLineLength + 2 × MaxStringSize.
func (c *Client) readLine() (string, error) {
	var (
		line    []byte
		scanned int // octets of line counted
		plain   int // octets outside quoted strings
		quoted  int // octets inside quoted strings, as sent
		decoded int // octets of the quoted string being read, unescaped

		inQuote, escaped bool
	)
	for {
		chunk, err := c.reader.ReadSlice('\n')
		line = append(line, chunk...)
		// Count neither the line end nor a CR that may begin one.
		end := len(line)
		if err == nil {
			end--
		}
		if end > scanned && line[end-1] == '\r' {
			end--
		}
		for _, b := range line[scanned:end] {
			switch {
			case !inQuote:
				plain++
				inQuote, decoded = b == '"', 0
			case escaped:
				escaped = false
				quoted++
				decoded++
			case b == '\\':
				escaped = true
				quoted++
			case b == '"':
				inQuote = false
				plain++
			default:
				quoted++
				decoded++
			}
			if decoded > c.maxString {
				return "", fmt.Errorf("managesieveclient: string exceeds the %d-octet limit", c.maxString)
			}
		}
		scanned = end
		if plain > c.maxLine || quoted-c.maxString > c.maxString {
			return "", errors.New("managesieveclient: response line too long")
		}
		switch err {
		case nil:
			response := string(line[:scanned])
			c.trace("S: ", response)
			return response, nil
		case bufio.ErrBufferFull:
		case io.EOF:
			if len(line) != 0 {
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		default:
			return "", err
		}
	}
}
