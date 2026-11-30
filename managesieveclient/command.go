package managesieveclient

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/migadu/go-managesieve/managesieve"
)

// maxQuoted is the longest quoted string RFC 5804 §4 allows, in octets
// including its surrounding quotes. A longer string goes as a literal.
const maxQuoted = 1024

// command is a command being put together: what goes on the wire, and the
// lines that stand for it in the trace.
type command struct {
	wire  strings.Builder
	trace []string
	line  strings.Builder // the trace of the line being written
}

func newCommand(verb string) *command {
	cmd := &command{}
	cmd.wire.WriteString(verb)
	cmd.line.WriteString(verb)
	return cmd
}

// atom adds s as it is, as a number.
func (cmd *command) atom(s string) *command {
	cmd.wire.WriteString(" " + s)
	cmd.line.WriteString(" " + s)
	return cmd
}

// str adds s as a string: quoted when a quoted string can hold it, a literal
// otherwise. A quoted string escapes only a quote and a backslash; one with a
// NUL, a CR or an LF in it, one that is not UTF-8 or one longer than RFC 5804
// allows goes as a literal.
func (cmd *command) str(s string) *command {
	q := managesieve.Quote(s)
	if !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\r\n") || len(q) > maxQuoted {
		return cmd.literal(s)
	}
	cmd.wire.WriteString(" " + q)
	cmd.line.WriteString(" " + q)
	return cmd
}

// secret adds s as a string, quoted when RFC 5804 allows and a literal
// otherwise, traced as [REDACTED].
func (cmd *command) secret(s string) *command {
	q := managesieve.Quote(s)
	if !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\r\n") || len(q) > maxQuoted {
		cmd.wire.WriteString(" {" + strconv.Itoa(len(s)) + "+}\r\n" + s)
	} else {
		cmd.wire.WriteString(" " + q)
	}
	cmd.line.WriteString(" [REDACTED]")
	return cmd
}

// literal adds s as a non-synchronizing literal (RFC 5804 §4), the only kind
// a client sends. Its octets are traced as their number.
func (cmd *command) literal(s string) *command {
	header := " {" + strconv.Itoa(len(s)) + "+}"
	cmd.wire.WriteString(header + "\r\n" + s)
	cmd.line.WriteString(header)
	cmd.trace = append(cmd.trace, cmd.line.String())
	cmd.line.Reset()
	cmd.line.WriteString("[" + strconv.Itoa(len(s)) + " octets]")
	return cmd
}

// send writes cmd and the line break that ends it. The line break goes even
// after a literal whose octets end in one: those belong to the literal.
func (c *Client) send(cmd *command) error {
	for _, line := range append(cmd.trace, cmd.line.String()) {
		c.trace("C: ", line)
	}
	if _, err := c.writer.WriteString(cmd.wire.String() + "\r\n"); err != nil {
		return err
	}
	return c.writer.Flush()
}
