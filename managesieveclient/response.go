package managesieveclient

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// isStatusLine reports whether line is a status response: OK, NO or BYE.
func isStatusLine(line string) bool {
	return statusAtom(line) != ""
}

// statusAtom recognizes a complete ASCII status token. Also accept a code
// parenthesis attached to the token, as some servers omit the space.
func statusAtom(line string) string {
	end := strings.IndexAny(line, " (")
	if end < 0 {
		end = len(line)
	}
	atom := line[:end]
	for _, status := range [...]string{"OK", "NO", "BYE"} {
		if len(atom) == len(status) && strings.EqualFold(atom, status) {
			return status
		}
	}
	return ""
}

// startsString reports whether s begins with a string, quoted or literal.
func startsString(s string) bool {
	return strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "{")
}

// readStatus reads the status response line (RFC 5804 §4): its response
// code (§1.3) and its text, which may be a literal read from the connection. A NO or
// a BYE is returned as a *ProtocolError; a line that is no status response at
// all, or a malformed one, as an error.
func (c *Client) readStatus(line string) error {
	status, code, message, err := c.parseStatus(line)
	if err != nil {
		return err
	}
	if status == "OK" {
		if code == "WARNINGS" && c.onWarning != nil {
			c.onWarning(message)
		}
		return nil
	}
	return &ProtocolError{Response: line, Status: status, Code: code, Message: message}
}

func (c *Client) parseStatus(line string) (status, code, message string, err error) {
	status = statusAtom(line)
	if status == "" {
		return "", "", "", &ProtocolError{Response: line}
	}

	rest := strings.TrimLeft(line[len(status):], " ")
	if strings.HasPrefix(rest, "(") {
		if code, rest, err = c.readResponseCode(rest[1:]); err != nil {
			return "", "", "", err
		}
		if rest != "" && rest[0] != ' ' {
			return "", "", "", fmt.Errorf("managesieveclient: malformed response %q", line)
		}
		rest = strings.TrimLeft(rest, " ")
	}

	// The bundled server and other deployments can send bare diagnostics.
	// Keep treating a leading quote or brace as protocol framing. RFC 5804
	// has the text be one string: bare text ending in a literal's header is
	// none, and whether the literal's octets follow cannot be told. Refuse
	// it, so that they are not read as the next response.
	if !startsString(rest) {
		if strings.ContainsAny(rest, "\r\n\x00") || strings.HasPrefix(rest, ")") || strings.HasPrefix(rest, "\t") || endsInLiteralHeader(rest) {
			return "", "", "", fmt.Errorf("managesieveclient: malformed response %q", line)
		}
		if len(rest) > c.maxString {
			return "", "", "", fmt.Errorf("managesieveclient: string exceeds the %d-octet limit", c.maxString)
		}
		return status, code, rest, nil
	}
	if message, rest, err = c.readString(rest); err != nil {
		return "", "", "", err
	}

	// Some deployed servers append plain prose after the quoted OK greeting,
	// quoting words in it too. A quoted string cannot hide a line end, but a
	// literal's header ending the line would leave its octets to be read as
	// the next response: refuse that, and control characters.
	if rest != "" && rest[0] != ' ' {
		return "", "", "", fmt.Errorf("managesieveclient: malformed response %q", line)
	}
	if rest = strings.TrimLeft(rest, " "); rest != "" && (status != "OK" || strings.ContainsAny(rest, "\r\n\x00") || endsInLiteralHeader(rest)) {
		return "", "", "", fmt.Errorf("managesieveclient: malformed response %q", line)
	}
	return status, code, message, nil
}

// endsInLiteralHeader reports whether s ends in what could be a literal's
// header, "{N}" or "{N+}", erring on the side of one: its digits may be
// missing, and spaces may follow it.
func endsInLiteralHeader(s string) bool {
	s = strings.TrimRight(s, " ")
	i := strings.LastIndexByte(s, '{')
	if i < 0 || !strings.HasSuffix(s, "}") {
		return false
	}
	digits := strings.TrimSuffix(s[i+1:len(s)-1], "+")
	return strings.Trim(digits, "0123456789") == ""
}

// readResponseCode reads a code after its opening parenthesis. RFC 5804 §4
// allows nested lists and strings in extensions. Consume unknown arguments so
// a literal in an argument cannot be mistaken for a response to the next
// command.
func (c *Client) readResponseCode(rest string) (string, string, error) {
	end := strings.IndexAny(rest, " ()\"{")
	if end < 0 {
		return "", "", fmt.Errorf("managesieveclient: unclosed response code")
	}
	name := rest[:end]
	if name == "" || name[0] == '/' || strings.ContainsAny(name, "\t\r\n\x00\\") {
		return "", "", fmt.Errorf("managesieveclient: malformed response code")
	}
	name = strings.ToUpper(name)
	rest = rest[end:]

	// REFERRAL takes a Sieve URI, whose authority can itself contain parentheses.
	// The URI has no spaces, so only the last ')' in that token closes the code.
	const sieveScheme = "sieve://"
	if name == "REFERRAL" && strings.HasPrefix(rest, " ") {
		arg := strings.TrimLeft(rest, " ")
		atom, _, _ := strings.Cut(arg, " ")
		if len(atom) > len(sieveScheme) && strings.EqualFold(atom[:len(sieveScheme)], sieveScheme) &&
			strings.HasSuffix(atom, ")") && !strings.ContainsAny(atom, "\t\r\n\x00\"{") {
			return name, arg[len(atom):], nil
		}
	}

	depth := 1
	firstInGroup := false
	for rest != "" {
		if rest[0] == ')' {
			depth--
			rest = rest[1:]
			if depth == 0 {
				return name, rest, nil
			}
			firstInGroup = false
			continue
		}
		if !firstInGroup {
			if rest[0] != ' ' {
				return "", "", fmt.Errorf("managesieveclient: malformed response code arguments")
			}
			rest = strings.TrimLeft(rest, " ")
			if rest == "" || rest[0] == ')' {
				return "", "", fmt.Errorf("managesieveclient: missing response code argument")
			}
		}
		firstInGroup = false
		switch {
		case startsString(rest):
			_, tail, err := c.readString(rest)
			if err != nil {
				return "", "", err
			}
			rest = tail
		case rest[0] == '(':
			depth++
			firstInGroup = true
			rest = rest[1:]
		default:
			end := strings.IndexAny(rest, " ()\"{")
			if end < 0 {
				return "", "", fmt.Errorf("managesieveclient: unclosed response code")
			}
			rest = rest[end:]
		}
	}
	return "", "", fmt.Errorf("managesieveclient: unclosed response code")
}

// readString reads the string s starts with (RFC 5804 §4) and returns its
// value and what follows it on the line. A quoted string is read from s; a
// literal's header ends s, and its octets and the rest of its line are read
// from the connection. A string longer than MaxStringSize is refused, a
// literal before any of its octets are read.
func (c *Client) readString(s string) (value, rest string, err error) {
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
	if _, err := io.ReadFull(c.reader, octets); err != nil {
		return "", "", err
	}
	c.trace("S: ", fmt.Sprintf("[%d octets]", n))
	if rest, err = c.readLine(); err != nil {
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
// as it is, as some servers leave them unquoted. Some servers send a list,
// such as NOTIFY's methods, as a quoted string for each item after the first
// string: the items are joined with a space, as RFC 5804 sends a list in one
// string, an empty one adding none, and the value they make is bounded by
// MaxStringSize.
func (c *Client) readCapability(line string) (name, value string, err error) {
	line = strings.TrimLeft(line, " ")
	if line == "" {
		return "", "", nil
	}
	var rest string
	if startsString(line) {
		if name, rest, err = c.readString(line); err != nil {
			return "", "", err
		}
		if rest != "" && rest[0] != ' ' {
			return "", "", fmt.Errorf("managesieveclient: malformed capability %q", line)
		}
	} else {
		name, rest, _ = strings.Cut(line, " ")
		if strings.ContainsAny(name, "\"{\t\r\n\x00") {
			return "", "", fmt.Errorf("managesieveclient: malformed capability %q", line)
		}
		if len(name) > c.maxString {
			return "", "", fmt.Errorf("managesieveclient: string exceeds the %d-octet limit", c.maxString)
		}
	}
	rest = strings.TrimLeft(rest, " ")
	if rest == "" {
		return name, "", nil
	}
	if !startsString(rest) {
		rest = strings.TrimRight(rest, " ")
		if strings.ContainsAny(rest, "\"{\r\n\x00") || strings.HasPrefix(rest, "\t") {
			return "", "", fmt.Errorf("managesieveclient: malformed capability %q", line)
		}
		if len(rest) > c.maxString {
			return "", "", fmt.Errorf("managesieveclient: string exceeds the %d-octet limit", c.maxString)
		}
		return name, rest, nil
	}
	var tail string
	if value, tail, err = c.readString(rest); err != nil {
		return "", "", err
	}
	var list strings.Builder
	list.WriteString(value)
	for strings.TrimLeft(tail, " ") != "" {
		if tail[0] != ' ' {
			return "", "", fmt.Errorf("managesieveclient: malformed capability %q", line)
		}
		if tail = strings.TrimLeft(tail, " "); !strings.HasPrefix(tail, `"`) {
			return "", "", fmt.Errorf("managesieveclient: malformed capability %q", line)
		}
		var item string
		if item, tail, err = c.readQuoted(tail); err != nil {
			return "", "", err
		}
		if item == "" {
			continue
		}
		if list.Len() > 0 {
			if list.Len()+1+len(item) > c.maxString {
				return "", "", fmt.Errorf("managesieveclient: string exceeds the %d-octet limit", c.maxString)
			}
			list.WriteByte(' ')
		}
		list.WriteString(item)
	}
	return name, list.String(), nil
}
