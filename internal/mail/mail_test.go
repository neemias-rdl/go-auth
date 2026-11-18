package mail

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	netmail "net/mail"
	"strings"
	"testing"
	"time"
)

var (
	testFrom = netmail.Address{Name: "Go Auth", Address: "no-reply@example.com"}
	testNow  = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
)

func TestBuildMessage(t *testing.T) {
	rcpt, msg, err := buildMessage(testFrom, "user@example.com", "Verify your email", "Click:\nhttps://x/verify?token=abc", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if rcpt.Address != "user@example.com" {
		t.Fatalf("rcpt = %q", rcpt.Address)
	}

	parsed, err := netmail.ReadMessage(bytes.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"From":    `"Go Auth" <no-reply@example.com>`,
		"To":      "<user@example.com>",
		"Subject": "Verify your email",
		"Date":    testNow.Format(time.RFC1123Z),
	} {
		if got := parsed.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if !bytes.Contains(msg, []byte("Click:\r\nhttps://x/verify?token=3Dabc")) {
		t.Errorf("body not CRLF quoted-printable:\n%s", msg)
	}
}

func TestBuildMessageRejectsInjection(t *testing.T) {
	cases := []struct {
		to, subject string
		want        error
	}{
		{"not an address", "s", ErrInvalidRecipient},
		{"a@example.com\r\nBcc: evil@example.com", "s", ErrInvalidRecipient},
		{"a@example.com", "hi\r\nBcc: evil@example.com", ErrInvalidSubject},
	}
	for _, c := range cases {
		if _, _, err := buildMessage(testFrom, c.to, c.subject, "b", testNow); !errors.Is(err, c.want) {
			t.Errorf("to=%q subject=%q: err = %v, want %v", c.to, c.subject, err, c.want)
		}
	}
}

func TestLogMailer(t *testing.T) {
	var buf bytes.Buffer
	m := NewLog(slog.New(slog.NewTextHandler(&buf, nil)), netmail.Address{})
	if err := m.Send(context.Background(), "user@example.com", "Hello", "link"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"to=user@example.com", "subject=Hello", "body=link", "no-reply@localhost"} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q: %s", want, out)
		}
	}
	if err := m.Send(context.Background(), "bad", "s", "b"); !errors.Is(err, ErrInvalidRecipient) {
		t.Errorf("err = %v", err)
	}
}

func TestNewSMTPRequiresConfig(t *testing.T) {
	if _, err := NewSMTP(SMTPConfig{Host: "h", Port: "25"}); !errors.Is(err, ErrMissingConfig) {
		t.Fatalf("err = %v", err)
	}
}

func TestSMTPMailerSend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type result struct {
		cmds []string
		data string
	}
	done := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		done <- fakeSMTP(conn)
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	m, err := NewSMTP(SMTPConfig{Host: host, Port: port, From: testFrom})
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return testNow }

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Send(ctx, "user@example.com", "Verify", "hello"); err != nil {
		t.Fatal(err)
	}

	res := <-done
	cmds := strings.Join(res.cmds, "\n")
	for _, want := range []string{"MAIL FROM:<no-reply@example.com>", "RCPT TO:<user@example.com>", "QUIT"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("missing command %q in:\n%s", want, cmds)
		}
	}
	if !strings.Contains(res.data, "Subject: Verify") || !strings.Contains(res.data, "hello") {
		t.Errorf("unexpected data:\n%s", res.data)
	}
}

func TestSMTPMailerRequireTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		done <- fakeSMTP(conn).cmds
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	m, err := NewSMTP(SMTPConfig{Host: host, Port: port, From: testFrom, RequireTLS: true})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Send(ctx, "user@example.com", "Verify", "hello"); !errors.Is(err, ErrTLSUnavailable) {
		t.Fatalf("err = %v, want %v", err, ErrTLSUnavailable)
	}

	for _, cmd := range <-done {
		if strings.HasPrefix(cmd, "MAIL") || strings.HasPrefix(cmd, "DATA") {
			t.Errorf("sent %q over plaintext", cmd)
		}
	}
}

// fakeSMTP speaks just enough SMTP for one message, without STARTTLS or AUTH.
func fakeSMTP(conn net.Conn) (res struct {
	cmds []string
	data string
}) {
	r := bufio.NewReader(conn)
	reply := func(s string) { conn.Write([]byte(s + "\r\n")) }
	reply("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		res.cmds = append(res.cmds, line)
		switch cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0]); cmd {
		case "EHLO", "HELO":
			reply("250 fake")
		case "MAIL", "RCPT":
			reply("250 OK")
		case "DATA":
			reply("354 go ahead")
			var data strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				data.WriteString(l)
			}
			res.data = data.String()
			reply("250 queued")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 unsupported")
		}
	}
}
