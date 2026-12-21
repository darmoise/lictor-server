// Package mail sends plain-text email.
package mail

import (
	"context"
	"strings"
)

// Mailer sends one plain-text message.
type Mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

// Mask hides most of the local part of an address for logs: u***@example.com.
func Mask(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 1 {
		return "***"
	}
	return email[:1] + "***" + email[at:]
}
