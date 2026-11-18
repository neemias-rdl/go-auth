package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	netmail "net/mail"
	"strings"
	"time"
)

var (
	ErrInvalidRecipient = errors.New("mail: invalid recipient address")
	ErrInvalidSubject   = errors.New("mail: subject must not contain line breaks")
)

type Mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

type header struct {
	From    netmail.Address
	To      netmail.Address
	Subject string
	Date    time.Time
}

func (h header) writeTo(buf *bytes.Buffer) {
	line := func(k, v string) { fmt.Fprintf(buf, "%s: %s\r\n", k, v) }
	line("From", h.From.String())
	line("To", h.To.String())
	line("Subject", mime.QEncoding.Encode("utf-8", h.Subject))
	line("Date", h.Date.Format(time.RFC1123Z))
	line("MIME-Version", "1.0")
	line("Content-Type", `text/plain; charset="utf-8"`)
	line("Content-Transfer-Encoding", "quoted-printable")
	buf.WriteString("\r\n")
}

func buildMessage(from netmail.Address, to, subject, body string, now time.Time) (*netmail.Address, []byte, error) {
	rcpt, err := netmail.ParseAddress(to)
	if err != nil {
		return nil, nil, ErrInvalidRecipient
	}
	if strings.ContainsAny(subject, "\r\n") {
		return nil, nil, ErrInvalidSubject
	}

	var buf bytes.Buffer
	header{From: from, To: *rcpt, Subject: subject, Date: now}.writeTo(&buf)

	qp := quotedprintable.NewWriter(&buf)
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if _, err := qp.Write([]byte(body)); err != nil {
		return nil, nil, fmt.Errorf("mail: encode body: %w", err)
	}
	if err := qp.Close(); err != nil {
		return nil, nil, fmt.Errorf("mail: encode body: %w", err)
	}
	return rcpt, buf.Bytes(), nil
}
