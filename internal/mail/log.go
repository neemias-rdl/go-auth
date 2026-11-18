package mail

import (
	"context"
	"log/slog"
	netmail "net/mail"
	"time"
)

type LogMailer struct {
	logger *slog.Logger
	from   netmail.Address
	now    func() time.Time
}

var DefaultLogFrom = netmail.Address{Address: "no-reply@localhost"}

func NewLog(logger *slog.Logger, from netmail.Address) *LogMailer {
	if logger == nil {
		logger = slog.Default()
	}
	if from.Address == "" {
		from = DefaultLogFrom
	}
	return &LogMailer{logger: logger, from: from, now: time.Now}
}

func (m *LogMailer) Send(ctx context.Context, to, subject, body string) error {
	rcpt, _, err := buildMessage(m.from, to, subject, body, m.now())
	if err != nil {
		return err
	}
	m.logger.InfoContext(ctx, "email (not sent)",
		"from", m.from.String(), "to", rcpt.Address, "subject", subject, "body", body)
	return nil
}
