package managesieveclient

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/migadu/go-managesieve/managesieve"
)

// simple sends cmd and reads the status response that is its whole answer.
func (c *Client) simple(ctx context.Context, cmd *command) error {
	return c.do(ctx, func() error {
		if err := c.send(cmd); err != nil {
			return err
		}
		return c.readDone()
	})
}

// readDone reads a status response, refusing any other line before it.
func (c *Client) readDone() error {
	line, err := c.readLine()
	if err != nil {
		return err
	}
	return c.readStatus(line)
}

// Noop sends NOOP (RFC 5804 §2.13). It finds out whether the session is still
// open: a server that ends a session as soon as it has accepted the login
// leaves a connection that fails here, before any command that changes
// something is sent. A server that does not implement NOOP answers NO.
func (c *Client) Noop(ctx context.Context) error {
	return c.simple(ctx, newCommand("NOOP"))
}

// ListScripts lists the account's scripts (RFC 5804 §2.7) and which one, if
// any, is active. It accepts at most Options.MaxScripts of them.
func (c *Client) ListScripts(ctx context.Context) ([]managesieve.ScriptInfo, error) {
	var scripts []managesieve.ScriptInfo
	err := c.do(ctx, func() error {
		if err := c.send(newCommand("LISTSCRIPTS")); err != nil {
			return err
		}
		for {
			line, err := c.readLine()
			if err != nil {
				return err
			}
			if isStatusLine(line) {
				return c.readStatus(line)
			}
			if !startsString(line) {
				return &ProtocolError{Response: line}
			}
			if len(scripts) == c.maxScripts {
				return fmt.Errorf("managesieveclient: more than %d scripts listed", c.maxScripts)
			}
			name, rest, err := c.readString(line)
			if err != nil {
				return err
			}
			script := managesieve.ScriptInfo{Name: name}
			switch rest = strings.TrimSpace(rest); {
			case rest == "":
			case strings.EqualFold(rest, "ACTIVE"):
				script.Active = true
			default:
				return &ProtocolError{Response: line}
			}
			scripts = append(scripts, script)
		}
	})
	if err != nil {
		return nil, err
	}
	return scripts, nil
}

// ErrNoScript reports a successful GETSCRIPT response that omitted the script.
// Some servers respond this way when the script has disappeared. The session
// remains usable. A server's NO (NONEXISTENT) is reported as a *ProtocolError.
var ErrNoScript = errors.New("managesieveclient: GETSCRIPT answered OK without a script")

// GetScript reads the script stored under name (RFC 5804 §2.9). A script
// longer than Options.MaxStringSize is refused. A server sends it as a literal
// or as a quoted string; a quoted one can take a line up to twice that, as
// each quote or backslash in it is escaped.
func (c *Client) GetScript(ctx context.Context, name string) (string, error) {
	var script string
	var hasScript bool
	err := c.do(ctx, func() error {
		if err := c.send(newCommand("GETSCRIPT").str(name)); err != nil {
			return err
		}
		line, err := c.readLineLimit(max(c.maxLine, 2*c.maxString+2))
		if err != nil {
			return err
		}
		if isStatusLine(line) {
			return c.readStatus(line)
		}
		if !startsString(line) {
			return &ProtocolError{Response: line}
		}
		value, rest, err := c.readString(line)
		if err != nil {
			return err
		}
		if strings.TrimSpace(rest) != "" {
			return &ProtocolError{Response: line}
		}
		if err := c.readDone(); err != nil {
			return err
		}
		script = value
		hasScript = true
		return nil
	})
	if err != nil {
		return "", err
	}
	if !hasScript {
		return "", ErrNoScript
	}
	return script, nil
}

// PutScript stores content under name (RFC 5804 §2.6). The server checks the
// script first, and refuses one it finds invalid with NO; its Message says
// why.
func (c *Client) PutScript(ctx context.Context, name, content string) error {
	return c.simple(ctx, newCommand("PUTSCRIPT").str(name).literal(content))
}

// CheckScript has the server check content without storing it (RFC 5804
// §2.12). It is answered as PutScript is. A server that does not implement it,
// one that does not advertise VERSION, answers NO.
func (c *Client) CheckScript(ctx context.Context, content string) error {
	return c.simple(ctx, newCommand("CHECKSCRIPT").literal(content))
}

// SetActive makes the script stored under name the active one (RFC 5804
// §2.8). An empty name leaves no script active.
func (c *Client) SetActive(ctx context.Context, name string) error {
	return c.simple(ctx, newCommand("SETACTIVE").str(name))
}

// DeleteScript removes the script stored under name (RFC 5804 §2.10). The
// server refuses to remove the active script: SetActive("") first.
func (c *Client) DeleteScript(ctx context.Context, name string) error {
	return c.simple(ctx, newCommand("DELETESCRIPT").str(name))
}

// RenameScript gives the script stored under oldName the name newName (RFC
// 5804 §2.11), keeping it active if it was.
func (c *Client) RenameScript(ctx context.Context, oldName, newName string) error {
	return c.simple(ctx, newCommand("RENAMESCRIPT").str(oldName).str(newName))
}

// HaveSpace asks whether a script of size octets could be stored under name
// (RFC 5804 §2.5). A server that would refuse it answers NO, with a QUOTA code.
func (c *Client) HaveSpace(ctx context.Context, name string, size int) error {
	return c.simple(ctx, newCommand("HAVESPACE").str(name).atom(strconv.Itoa(size)))
}
