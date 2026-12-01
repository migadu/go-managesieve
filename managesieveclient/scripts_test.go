package managesieveclient_test

import (
	"context"
	"crypto/tls"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/migadu/go-managesieve/managesieve"
	"github.com/migadu/go-managesieve/managesieveclient"
	"github.com/migadu/go-managesieve/managesieveserver"
)

// signedIn dials a server backed by store and signs in as user@example.com.
func signedIn(t *testing.T, opts managesieveserver.Options) (*managesieveclient.Client, context.Context) {
	t.Helper()
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = 5 * time.Second
	}
	opts.InsecureAuth = true
	addr := startServer(t, opts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	c, err := managesieveclient.Dial(ctx, addr, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.AuthenticatePlain(ctx, "", "user@example.com", "secret"); err != nil {
		t.Fatal(err)
	}
	return c, ctx
}

// refusal returns err as the NO it should be, with the response code it
// should carry.
func refusal(t *testing.T, err error, code string) *managesieveclient.ProtocolError {
	t.Helper()
	var perr *managesieveclient.ProtocolError
	if !errors.As(err, &perr) || perr.Status != "NO" || perr.Code != code {
		t.Fatalf("got %v, want a NO with code %q", err, code)
	}
	return perr
}

// The script commands, each against a server that implements them, and the
// session still usable after each NO.
func TestScriptCommands(t *testing.T) {
	store := newStore()
	c, ctx := signedIn(t, managesieveserver.Options{NewSession: store.NewSession, SieveExtensions: []string{"fileinto"}})

	if scripts, err := c.ListScripts(ctx); err != nil || len(scripts) != 0 {
		t.Fatalf("ListScripts on an empty account = %v, %v", scripts, err)
	}
	const keep = "keep;\r\n"
	if err := c.PutScript(ctx, "main", keep); err != nil {
		t.Fatalf("PutScript: %v", err)
	}
	if err := c.PutScript(ctx, `other "one"`, "discard;"); err != nil {
		t.Fatalf("PutScript: %v", err)
	}
	if err := c.SetActive(ctx, "main"); err != nil {
		t.Fatalf("SetActive: %v", err)
	}
	scripts, err := c.ListScripts(ctx)
	want := []managesieve.ScriptInfo{{Name: "main", Active: true}, {Name: `other "one"`}}
	if err != nil || !reflect.DeepEqual(scripts, want) {
		t.Fatalf("ListScripts = %+v, %v; want %+v", scripts, err, want)
	}
	if got, err := c.GetScript(ctx, "main"); err != nil || got != keep {
		t.Fatalf("GetScript = %q, %v; want %q", got, err, keep)
	}

	_, err = c.GetScript(ctx, "missing")
	refusal(t, err, "NONEXISTENT")
	refusal(t, c.DeleteScript(ctx, "main"), "ACTIVE")
	refusal(t, c.SetActive(ctx, "missing"), "NONEXISTENT")
	refusal(t, c.RenameScript(ctx, "main", `other "one"`), "ALREADYEXISTS")

	if err := c.RenameScript(ctx, "main", "renamed"); err != nil {
		t.Fatalf("RenameScript: %v", err)
	}
	if err := c.HaveSpace(ctx, "next", 100); err != nil {
		t.Fatalf("HaveSpace: %v", err)
	}
	if err := c.Noop(ctx); err != nil {
		t.Fatalf("Noop: %v", err)
	}
	if err := c.SetActive(ctx, ""); err != nil {
		t.Fatalf("SetActive(\"\"): %v", err)
	}
	if err := c.DeleteScript(ctx, "renamed"); err != nil {
		t.Fatalf("DeleteScript: %v", err)
	}
	scripts, err = c.ListScripts(ctx)
	want = []managesieve.ScriptInfo{{Name: `other "one"`}}
	if err != nil || !reflect.DeepEqual(scripts, want) {
		t.Fatalf("ListScripts = %+v, %v; want %+v", scripts, err, want)
	}
	if err := c.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
}

// A script the server finds invalid is refused with its reason, by
// CHECKSCRIPT and by PUTSCRIPT, and is not stored.
func TestInvalidScriptIsRefusedWithItsReason(t *testing.T) {
	store := newStore()
	store.Validate = func(content string) (string, error) {
		if strings.Contains(content, "bad") {
			return "", errors.New("line 1: unknown command bad")
		}
		return "", nil
	}
	c, ctx := signedIn(t, managesieveserver.Options{NewSession: store.NewSession})

	if err := c.CheckScript(ctx, "keep;"); err != nil {
		t.Fatalf("CheckScript of a valid script: %v", err)
	}
	for name, err := range map[string]error{
		"CheckScript": c.CheckScript(ctx, "bad;"),
		"PutScript":   c.PutScript(ctx, "main", "bad;"),
	} {
		var perr *managesieveclient.ProtocolError
		if !errors.As(err, &perr) || perr.Status != "NO" || !strings.Contains(perr.Message, "unknown command bad") {
			t.Errorf("%s = %v, want a NO giving the reason", name, err)
		}
	}
	if scripts, err := c.ListScripts(ctx); err != nil || len(scripts) != 0 {
		t.Errorf("ListScripts = %v, %v; want the refused script not stored", scripts, err)
	}
}

// StartTLS upgrades only when called, so a caller can decide from the
// greeting, and it verifies the server's certificate.
func TestStartTLSVerifiesTheCertificate(t *testing.T) {
	addr := startServer(t, managesieveserver.Options{
		NewSession:  newStore().NewSession,
		TLSConfig:   testTLSConfig(t),
		IdleTimeout: 5 * time.Second,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := managesieveclient.Dial(ctx, addr, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, ok := c.Capabilities()["STARTTLS"]; !ok {
		t.Fatal("STARTTLS not offered")
	}
	err = c.StartTLS(ctx, &tls.Config{ServerName: "localhost"})
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("StartTLS with an untrusted certificate = %v, want a verification error", err)
	}
	if err := c.AuthenticatePlain(ctx, "", "user@example.com", "secret"); err == nil {
		t.Fatal("authenticated after a failed upgrade")
	}

	c, err = managesieveclient.Dial(ctx, addr, managesieveclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.StartTLS(ctx, &tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("StartTLS: %v", err)
	}
	if _, ok := c.Capabilities()["STARTTLS"]; ok {
		t.Error("STARTTLS still advertised after the upgrade")
	}
	if err := c.AuthenticatePlain(ctx, "", "user@example.com", "secret"); err != nil {
		t.Fatalf("AuthenticatePlain over TLS: %v", err)
	}
}

// RFC 5804 §2.1 has a server send its capabilities after AUTHENTICATE when a
// SASL security layer is set up; some send them anyway, before the OK. They
// are read as a capability block is, and replace the capabilities held.
func TestAuthenticatePlainReadsCapabilitiesBeforeItsStatus(t *testing.T) {
	before := map[string]string{"SASL": "PLAIN", "STARTTLS": ""}
	after := map[string]string{"IMPLEMENTATION": "Example", "SIEVE": "fileinto vacation"}
	c, ctx, _ := scripted(t, managesieveclient.Options{}, "\"SASL\" \"PLAIN\"\r\n\"STARTTLS\"\r\nOK\r\n",
		"\"SIEVE\" \"fileinto\"\r\nNO \"Authentication failed\"\r\n",
		"OK\r\n",
		"\"IMPLEMENTATION\" \"Example\"\r\n\"SIEVE\" \"fileinto\" \"vacation\"\r\nOK (SASL \"\") \"Logged in\"\r\n",
		"OK\r\n")
	refusal(t, c.AuthenticatePlain(ctx, "", "ada@example.com", "wrong"), "")
	if got := c.Capabilities(); !reflect.DeepEqual(got, before) {
		t.Errorf("capabilities after a NO = %q, want %q", got, before)
	}
	if err := c.AuthenticatePlain(ctx, "", "ada@example.com", "right"); err != nil {
		t.Fatalf("an OK alone: %v", err)
	}
	if got := c.Capabilities(); !reflect.DeepEqual(got, before) {
		t.Errorf("capabilities after an OK alone = %q, want %q", got, before)
	}
	if err := c.AuthenticatePlain(ctx, "", "ada@example.com", "right"); err != nil {
		t.Fatalf("capabilities before the OK: %v", err)
	}
	if got := c.Capabilities(); !reflect.DeepEqual(got, after) {
		t.Errorf("capabilities = %q, want %q", got, after)
	}
	if err := c.Noop(ctx); err != nil {
		t.Errorf("the next command: %v", err)
	}
}

// Capabilities before AUTHENTICATE's status are bounded as a capability block
// is, and so is the exchange as a whole; a line that is no capability is
// refused.
func TestAuthenticatePlainBoundsTheCapabilitiesBeforeItsStatus(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		opts        managesieveclient.Options
	}{
		{"too many lines", "\"A\"\r\n\"B\"\r\n\"C\"\r\nOK\r\n", managesieveclient.Options{MaxCapabilityLines: 3}},
		{"too many octets", strings.Repeat("\"CAPABILITY\"\r\n", 8) + "OK\r\n", managesieveclient.Options{MaxResponseBytes: 64}},
		{"malformed line", "\"CAP\" \"a\" b\r\nOK\r\n", managesieveclient.Options{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ctx, _ := scripted(t, tc.opts, "OK\r\n", tc.reply)
			if err := c.AuthenticatePlain(ctx, "", "ada@example.com", "pass"); err == nil || isRefusal(err) {
				t.Fatalf("AuthenticatePlain = %v, want an error that is no NO", err)
			}
			if !closed(c) {
				t.Error("the connection was left open, out of step")
			}
		})
	}
}

func isRefusal(err error) bool {
	var perr *managesieveclient.ProtocolError
	return errors.As(err, &perr) && perr.Status == "NO"
}
