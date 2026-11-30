package managesieveclient_test

import (
	"errors"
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

func TestReferralAuthorityCanContainParentheses(t *testing.T) {
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "OK\r\n",
		"BYE (REFERRAL sieve://user(a)@example.com) \"redirected\"\r\n")
	var perr *managesieveclient.ProtocolError
	if err := c.Noop(ctx); !errors.As(err, &perr) || perr.Status != "BYE" || perr.Code != "REFERRAL" || perr.Message != "redirected" {
		t.Fatalf("Noop = %v, want a BYE referral with its message", err)
	}
}

func TestMalformedStatusFramingClosesTheConnection(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"unclosed nested code", "NO (X-TEST (ARG 3)\r\n"},
		{"extra code parenthesis", "OK (X-TEST))\r\n"},
		{"oversized literal argument", "NO (X-TEST {5}\r\n"},
		{"oversized bare message", "NO refused\r\n"},
		{"second string on OK", "OK \"done\" {3}\r\n"},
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
