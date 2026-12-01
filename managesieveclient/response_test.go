package managesieveclient_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/migadu/go-managesieve/managesieveclient"
)

func TestStatusAtomsUseASCIICaseFolding(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "notify \"mailto\"\r\noK \"ready\"\r\n",
		"oK\r\n", "nO (TrYlAtEr) \"try later\"\r\n", "bYe \"session ended\"\r\n")
	if got := c.Capabilities()["NOTIFY"]; got != "mailto" {
		t.Errorf("NOTIFY capability = %q, want mailto", got)
	}
	if err := c.Noop(ctx); err != nil {
		t.Fatalf("mixed-case OK: %v", err)
	}
	refusal(t, c.Noop(ctx), "TRYLATER")
	var perr *managesieveclient.ProtocolError
	if err := c.Noop(ctx); !errors.As(err, &perr) || perr.Status != "BYE" {
		t.Fatalf("mixed-case BYE = %v, want a BYE protocol error", err)
	}
	if !closed(c) {
		t.Error("the connection was left open after BYE")
	}

	for _, atom := range []string{"OKAY", "O\u212A"} {
		t.Run(atom, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", atom+"\r\n")
			var perr *managesieveclient.ProtocolError
			if err := c.Noop(ctx); !errors.As(err, &perr) || perr.Status != "" {
				t.Errorf("Noop with %q = %v, want an unexpected response error", atom, err)
			}
		})
	}
}

func TestResponseCodeArgumentsLeaveTheNextResponseInStep(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n",
		"OK (X-TEST (ARG 1 (\"already) inside\" {6}\r\na)\r\nbc)) 3) {4}\r\ntext\r\n",
		"NO (X-TEST ({3}\r\nabc)) {6}\r\nrefuse\r\n",
		"OK (TAG {4}\r\na)bc) \"done\"\r\n",
		"OK\r\n")
	if err := c.Noop(ctx); err != nil {
		t.Fatalf("nested code with literal arguments and literal message: %v", err)
	}
	if err := refusal(t, c.Noop(ctx), "X-TEST"); err.Message != "refuse" {
		t.Errorf("response message = %q, want refuse", err.Message)
	}
	if err := c.Noop(ctx); err != nil {
		t.Fatalf("TAG literal: %v", err)
	}
	if err := c.Noop(ctx); err != nil {
		t.Fatalf("command following the literal arguments: %v", err)
	}
}

func TestBareServerRefusalsRemainTyped(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n",
		"NO Authentication failed\r\n", "OK\r\n", "BYE Authentication failed\r\n")
	if err := refusal(t, c.AuthenticatePlain(ctx, "", "alice", "wrong"), ""); err.Message != "Authentication failed" {
		t.Errorf("authentication refusal = %q, want Authentication failed", err.Message)
	}
	if err := c.AuthenticatePlain(ctx, "", "alice", "right"); err != nil {
		t.Fatalf("authentication after a bare NO: %v", err)
	}
	var perr *managesieveclient.ProtocolError
	if err := c.Noop(ctx); !errors.As(err, &perr) || perr.Status != "BYE" || perr.Message != "Authentication failed" {
		t.Fatalf("bare BYE = %v, want a BYE protocol error with its message", err)
	}
	if !closed(c) {
		t.Error("the connection was left open after BYE")
	}
}

// RFC 5804 §4 has a response's text be one string. Bare text that ends in a
// literal's header is none, and leaves the client unable to tell whether the
// literal's octets follow: were they read as the next response, a server
// could answer a command it has not been sent. Such a line is refused and the
// connection closed, whatever the status.
func TestABareStatusTextEndingInALiteralHeaderClosesTheConnection(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"NO", "NO refused {4}\r\nOK\r\n"},
		{"NO with code", "NO (TRYLATER) refused {4+}\r\nOK\r\n"},
		{"OK", "OK done {4}\r\nOK\r\n"},
		{"BYE", "BYE closing {4}\r\nOK\r\n"},
		{"spaces after the header", "NO refused {4}  \r\nOK\r\n"},
		{"no digits", "NO refused {}\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n", tc.reply, "NO \"the answer to the next command\"\r\n")
			first := c.Noop(ctx)
			var perr *managesieveclient.ProtocolError
			if first == nil || errors.As(first, &perr) && perr.Status != "" {
				t.Fatalf("Noop = %v, then %v; want a malformed response", first, c.Noop(ctx))
			}
			if !closed(c) {
				t.Error("the connection was left open, out of step")
			}
		})
	}
}

// Braces elsewhere in bare text, and a literal that is the whole text, as
// RFC 5804 frames it, are read as before.
func TestABareStatusTextMayHoldBraces(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n",
		"NO Script {main} not found\r\n", "NO see {5} below\r\n", "NO {7}\r\nrefused\r\n", "OK\r\n")
	for _, want := range []string{"Script {main} not found", "see {5} below", "refused"} {
		if err := refusal(t, c.Noop(ctx), ""); err.Message != want {
			t.Errorf("message = %q, want %q", err.Message, want)
		}
	}
	if err := c.Noop(ctx); err != nil {
		t.Errorf("the next command: %v", err)
	}
}

func TestReferralAuthorityCanContainParentheses(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n",
		"BYE (REFERRAL sieve://user(a)@example.com) \"redirected\"\r\n")
	var perr *managesieveclient.ProtocolError
	if err := c.Noop(ctx); !errors.As(err, &perr) || perr.Status != "BYE" || perr.Code != "REFERRAL" || perr.Message != "redirected" {
		t.Fatalf("Noop = %v, want a BYE referral with its message", err)
	}
}

// Some servers run an OK's text on past its string, quoting words in it or
// putting braces there. The text is read as prose, but for a literal's header
// at the end of the line, whose octets would follow.
func TestStatusTextRunsOnPastItsString(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK \"Example\" ready, say \"hi\".\r\n",
		"OK \"done\" see {RFC 5804} \"2.13\"\r\n", "OK (WARNINGS) \"line 1\" {3} \"x\" {5}x\r\n", "OK\r\n")
	if got := c.Greeting(); got != `OK "Example" ready, say "hi".` {
		t.Errorf("greeting = %q", got)
	}
	for i := range 3 {
		if err := c.Noop(ctx); err != nil {
			t.Fatalf("NOOP %d: %v", i+1, err)
		}
	}
}

func TestMalformedStatusFramingClosesTheConnection(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"unclosed nested code", "NO (X-TEST (ARG 3)\r\n"},
		{"extra code parenthesis", "OK (X-TEST))\r\n"},
		{"oversized literal argument", "NO (X-TEST {5}\r\n"},
		{"oversized bare message", "NO refused\r\n"},
		{"second string on OK", "OK \"done\" {3}\r\n"},
		{"literal after text on OK", "OK \"done\" \"see\" {3+}\r\n"},
		{"literal and spaces after text on OK", "OK \"done\" see {3}  \r\n"},
		{"empty literal header after text on OK", "OK \"done\" see {}\r\n"},
		{"NUL after string on OK", "OK \"done\" a\x00b\r\n"},
		{"CR after string on OK", "OK \"done\" a\rb\r\n"},
		{"second string on NO", "NO \"done\" \"more\"\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{MaxStringSize: 4}, "OK\r\n", tc.reply)
			if err := c.Noop(ctx); err == nil {
				t.Fatal("Noop accepted a malformed response")
			}
			if !closed(c) {
				t.Error("the connection was left open after a malformed response")
			}
		})
	}
}

func TestCapabilitiesAcceptValidQuotedLiteralAndUnquotedForms(t *testing.T) {
	c, _, _ := scripted(t, managesieveclient.Options{},
		"{4}\r\nSIEV {8}\r\nfileinto\r\n"+
			"\"NOTIFY\" \"mailto\"  \r\n"+
			"\"LANGUAGE\" {2}\r\nen  \r\n"+
			"\"STARTTLS\"  \r\n"+
			"X-CUSTOM bare value  \r\n"+
			"X-FLAG  \r\n"+
			"OK\r\n")
	want := map[string]string{
		"SIEV":     "fileinto",
		"NOTIFY":   "mailto",
		"LANGUAGE": "en",
		"STARTTLS": "",
		"X-CUSTOM": "bare value",
		"X-FLAG":   "",
	}
	if got := c.Capabilities(); !reflect.DeepEqual(got, want) {
		t.Errorf("capabilities = %q, want %q", got, want)
	}
}

// Some servers send a capability's list, such as NOTIFY's methods, as a
// string for each item. Its items are joined with a space, as RFC 5804 sends
// such a list in one string; an empty string adds none.
func TestCapabilityWithSeveralValueStrings(t *testing.T) {
	c, _, _ := scripted(t, managesieveclient.Options{},
		"\"NOTIFY\" \"mailto\" \"xmpp\"\r\n"+
			"SIEVE \"fileinto\"  \"vacation\" \"im\\\"port\"  \r\n"+
			"\"X-LITERAL\" {3}\r\nabc \"def\"\r\n"+
			"\"X-EMPTY\" \"\" \"x\" \"\"\r\n"+
			"OK\r\n")
	want := map[string]string{
		"NOTIFY":    "mailto xmpp",
		"SIEVE":     `fileinto vacation im"port`,
		"X-LITERAL": "abc def",
		"X-EMPTY":   "x",
	}
	if got := c.Capabilities(); !reflect.DeepEqual(got, want) {
		t.Errorf("capabilities = %q, want %q", got, want)
	}
}

func TestMalformedCapabilityFramingClosesTheConnection(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"values past the limit together", "\"CAP\" \"ab\" \"cd\"\r\nOK\r\n"},
		{"missing space between values", "\"CAP\" \"a\"\"b\"\r\nOK\r\n"},
		{"text after values", "\"CAP\" \"a\" \"b\" c\r\nOK\r\n"},
		{"unclosed second value", "\"CAP\" \"a\" \"b\r\nOK\r\n"},
		{"trailing literal after quoted value", "\"CAP\" \"val\" {3}\r\nabc\r\nOK\r\n"},
		{"trailing literal after values", "\"CAP\" \"a\" \"b\" {3}\r\nabc\r\nOK\r\n"},
		{"trailing text after literal value", "\"CAP\" {3}\r\nval extra\r\nOK\r\n"},
		{"missing space between quoted name and value", "\"CAP\"\"val\"\r\nOK\r\n"},
		{"missing space after literal name", "{3}\r\nCAP\"val\"\r\nOK\r\n"},
		{"trailing space on literal header", "\"CAP\" {3} \r\nval\r\nOK\r\n"},
		{"unquoted name with literal brace", "CAP{3}\r\nval\r\nOK\r\n"},
		{"unquoted name with quote", "CAP\"val\"\r\nOK\r\n"},
		{"unquoted value with literal brace", "\"CAP\" val {3}\r\nabc\r\nOK\r\n"},
		{"unquoted value with quote", "\"CAP\" val \"x\"\r\nOK\r\n"},
		{"unquoted name past limit", "TOOLONG \"v\"\r\nOK\r\n"},
		{"unquoted value past limit", "\"CAP\" toolong\r\nOK\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, managesieveclient.Options{MaxStringSize: 4}, "OK\r\n", tc.reply)
			if _, err := c.Capability(ctx); err == nil {
				t.Fatal("Capability accepted a malformed capability line")
			}
			if !closed(c) {
				t.Error("the connection was left open after a malformed capability line")
			}
		})
	}
}
