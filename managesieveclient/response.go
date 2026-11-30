package managesieveclient

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// isStatusLine reports whether line is a status response: OK, NO or BYE.
func isStatusLine(line string) bool {
	return isStatus(line, "OK") || isStatus(line, "NO") || isStatus(line, "BYE")
}

// startsString reports whether s begins with a string, quoted or literal.
func startsString(s string) bool {
	return strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "{")
}

// readStatus reads the status response line (RFC 5804 §4): its response
// code (§1.3) and its text, which may be a literal read from the connection. A NO or
// a BYE is returned as a *ProtocolError; a line that is no status response at
// all, or a malformed one, as an error.
//
// The text of an OK may be followed by bare words, as in a greeting some
// deployed servers send ("OK "Sora" ManageSieve server ready."), and they are
// ignored. The text of a NO or a BYE is only ever a string.
func (c *Client) readStatus(ctx context.Context, line string) error {
	status := ""
	for _, s := range []string{"OK", "NO", "BYE"} {
		if isStatus(line, s) {
			status = s
		}
	}
	if status == "" {
		return &ProtocolError{Response: line}
	}

	rest := strings.TrimLeft(line[len(status):], " ")
	code := ""
	if strings.HasPrefix(rest, "(") {
		end := responseCodeEnd(rest)
		if end < 0 {
			return fmt.Errorf("managesieveclient: unclosed response code in %q", line)
		}
		if fields := strings.Fields(rest[1:end]); len(fields) > 0 {
			code = strings.ToUpper(fields[0])
		}
		rest = strings.TrimLeft(rest[end+1:], " ")
	}

	text := ""
	if startsString(rest) {
		var err error
		if text, rest, err = c.readString(ctx, rest); err != nil {
			return err
		}
	}
	if strings.TrimSpace(rest) != "" && status != "OK" {
		return fmt.Errorf("managesieveclient: malformed response %q", line)
	}

	if status == "OK" {
		return nil
	}
	return &ProtocolError{Response: line, Status: status, Code: code, Message: text}
}

// responseCodeEnd returns the index of the parenthesis that closes the
// response code s starts with, past any quoted string inside it, such as the
// one of a TAG, or -1 when the line ends first.
func responseCodeEnd(s string) int {
	quoted := false
	for i := 1; i < len(s); i++ {
		switch {
		case quoted && s[i] == '\\':
			i++
		case s[i] == '"':
			quoted = !quoted
		case !quoted && s[i] == ')':
			return i
		}
	}
	return -1
}

// readString reads the string s starts with (RFC 5804 §4) and returns its
// value and what follows it on the line. A quoted string is read from s; a
// literal's header ends s, and its octets and the rest of its line are read
// from the connection. A string longer than MaxStringSize is refused, a
// literal before any of its octets are read.
func (c *Client) readString(ctx context.Context, s string) (value, rest string, err error) {
	if strings.HasPrefix(s, `"`) {
		return c.readQuoted(s)
	}
	if !strings.HasPrefix(s, "{") {
		return "", "", fmt.Errorf("managesieveclient: expected a string, got %q", s)
	}
	n, err := c.literalSize(s)
	if err != nil {
		return "", "", err
	}
	octets := make([]byte, n)
	c.armReadDeadline(ctx)
	if _, err := io.ReadFull(c.reader, octets); err != nil {
		return "", "", err
	}
	c.trace("S: ", fmt.Sprintf("[%d octets]", n))
	if rest, err = c.readLine(ctx); err != nil {
		return "", "", err
	}
	return string(octets), rest, nil
}

// readQuoted reads the quoted string s starts with, undoing its escapes.
// RFC 5804 escapes only a quote and a backslash; whatever else follows a
// backslash is taken as it is.
func (c *Client) readQuoted(s string) (value, rest string, err error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '"':
			return b.String(), s[i+1:], nil
		case '\\':
			if i++; i == len(s) {
				return "", "", fmt.Errorf("managesieveclient: unclosed quoted string")
			}
			ch = s[i]
		}
		if b.Len() == c.maxString {
			return "", "", fmt.Errorf("managesieveclient: string exceeds the %d-octet limit", c.maxString)
		}
		b.WriteByte(ch)
	}
	return "", "", fmt.Errorf("managesieveclient: unclosed quoted string")
}

// literalSize reads the size from header, a literal's "{N}" or "{N+}", which
// ends its line. A size past MaxStringSize is refused.
func (c *Client) literalSize(header string) (int, error) {
	digits, ok := strings.CutPrefix(header, "{")
	if ok {
		digits, ok = strings.CutSuffix(digits, "}")
	}
	digits = strings.TrimSuffix(digits, "+")
	if !ok || digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, fmt.Errorf("managesieveclient: malformed literal %q", header)
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n > c.maxString {
		return 0, fmt.Errorf("managesieveclient: literal of %s octets exceeds the %d-octet limit", digits, c.maxString)
	}
	return n, nil
}

// readCapability reads a capability line (RFC 5804 §1.7): a name and an
// optional value, each a string. A name or a value that is not one is taken
// as it is, as some servers leave them unquoted.
func (c *Client) readCapability(ctx context.Context, line string) (name, value string, err error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", nil
	}
	var rest string
	if startsString(line) {
		if name, rest, err = c.readString(ctx, line); err != nil {
			return "", "", err
		}
	} else {
		name, rest, _ = strings.Cut(line, " ")
	}
	rest = strings.TrimSpace(rest)
	if !startsString(rest) {
		return name, rest, nil
	}
	if value, _, err = c.readString(ctx, rest); err != nil {
		return "", "", err
	}
	return name, value, nil
}
