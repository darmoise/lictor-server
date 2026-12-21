package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// SMTP sends mail through an SMTP server using net/smtp.
type SMTP struct {
	Host, Port, User, Pass, From string
	TLS                          string // starttls | tls | none

	rootCAs *x509.CertPool // tests only: REPLACES the system roots (nil keeps them)
}

// helloName returns the domain part of an address, or "localhost".
func helloName(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 && i+1 < len(addr) {
		return addr[i+1:]
	}
	return "localhost"
}

func clean(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// buildMessage renders a complete RFC 5322 message. The subject is always
// B-encoded (the templates are not ASCII), the body is quoted-printable UTF-8.
func buildMessage(from, rcpt, subject, body string, now time.Time) string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	domain := "localhost"
	if a, err := mail.ParseAddress(from); err == nil {
		if i := strings.LastIndex(a.Address, "@"); i >= 0 {
			domain = a.Address[i+1:]
		}
	}
	var qp bytes.Buffer
	w := quotedprintable.NewWriter(&qp)
	w.Write([]byte(strings.ReplaceAll(body, "\r\n", "\n")))
	w.Close()
	return "From: " + clean(from) + "\r\nTo: " + clean(rcpt) +
		"\r\nSubject: " + mime.BEncoding.Encode("utf-8", clean(subject)) +
		"\r\nDate: " + now.UTC().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <" + hex.EncodeToString(id[:]) + "@" + domain + ">" +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		qp.String()
}

// Send implements Mailer.
func (s *SMTP) Send(ctx context.Context, to, subject, body string) error {
	from, err := mail.ParseAddress(s.From)
	if err != nil {
		return errors.New("smtp: invalid SMTP_FROM")
	}
	rcpt, err := mail.ParseAddress(to)
	if err != nil {
		return errors.New("smtp: invalid recipient")
	}
	addr := net.JoinHostPort(s.Host, s.Port)
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp: connect: %w", err)
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	tlsCfg := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12, RootCAs: s.rootCAs}
	if s.TLS == "tls" {
		conn = tls.Client(conn, tlsCfg)
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp: handshake: %w", err)
	}
	defer c.Close()
	// Some providers reject the default EHLO name "localhost": use the domain of SMTP_FROM.
	if err := c.Hello(helloName(from.Address)); err != nil {
		return fmt.Errorf("smtp: hello: %w", err)
	}
	if s.TLS == "starttls" {
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp: starttls: %w", err)
		}
	}
	if s.User != "" {
		if err := c.Auth(smtp.PlainAuth("", s.User, s.Pass, s.Host)); err != nil {
			return errors.New("smtp: authentication failed")
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return fmt.Errorf("smtp: sender rejected: %w", err)
	}
	if err := c.Rcpt(rcpt.Address); err != nil {
		return fmt.Errorf("smtp: recipient rejected: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := buildMessage(s.From, rcpt.Address, subject, body, time.Now())
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
