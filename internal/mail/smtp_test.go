package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type session struct {
	Hello, From, Rcpt, Data, Auth string
	TLS                           bool
}

type fakeServer struct {
	host, port string
	mu         sync.Mutex
	sessions   []session
}

func (f *fakeServer) last(t *testing.T) session {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sessions) == 0 {
		t.Fatal("the server saw no session")
	}
	return f.sessions[len(f.sessions)-1]
}

// startFakeSMTP runs a tiny SMTP server. mode is plain, tls (implicit) or starttls.
func startFakeSMTP(t *testing.T, mode string, cfg *tls.Config, rejectRcpt bool) *fakeServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if mode == "tls" {
		l = tls.NewListener(l, cfg)
	}
	t.Cleanup(func() { l.Close() })
	f := &fakeServer{}
	f.host, f.port, _ = net.SplitHostPort(l.Addr().String())
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c, mode, cfg, rejectRcpt)
		}
	}()
	return f
}

func (f *fakeServer) serve(c net.Conn, mode string, cfg *tls.Config, rejectRcpt bool) {
	defer c.Close()
	var s session
	s.TLS = mode == "tls"
	r := bufio.NewReader(c)
	say := func(line string) { io.WriteString(c, line+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO "):
			s.Hello = line[5:]
			say("250-fake")
			say("250-AUTH PLAIN")
			if mode == "starttls" && !s.TLS {
				say("250-STARTTLS")
			}
			say("250 8BITMIME")
		case up == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, cfg)
			c, r, s.TLS = tc, bufio.NewReader(tc), true
			say = func(line string) { io.WriteString(tc, line+"\r\n") }
		case strings.HasPrefix(up, "AUTH PLAIN "):
			raw, _ := base64.StdEncoding.DecodeString(line[11:])
			s.Auth = strings.ReplaceAll(string(raw), "\x00", "|")
			say("235 ok")
		case strings.HasPrefix(up, "MAIL FROM:"):
			s.From = line[10:]
			say("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			s.Rcpt = line[8:]
			if rejectRcpt {
				say("550 no such user")
			} else {
				say("250 ok")
			}
		case up == "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.Data = b.String()
			say("250 queued")
		case up == "QUIT":
			// Record the session before answering: the client returns as soon as it reads "221",
			// and the test must already see the session then.
			f.mu.Lock()
			f.sessions = append(f.sessions, s)
			f.mu.Unlock()
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func selfSigned(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

func decodeBody(t *testing.T, data string) (header, body string) {
	t.Helper()
	header, rest, _ := strings.Cut(data, "\r\n\r\n")
	b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(rest)))
	if err != nil {
		t.Fatal(err)
	}
	return header, string(b)
}

func TestSMTPSendPlain(t *testing.T) {
	srv := startFakeSMTP(t, "plain", nil, false)
	m := &SMTP{Host: srv.host, Port: srv.port, From: "Lictor <noreply@example.com>", TLS: "none"}
	subject, body := "Sujet de l'été", "Corps du message\nsecond line with = and ünïcode\n"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.Send(ctx, "user@example.com", subject, body); err != nil {
		t.Fatal(err)
	}
	s := srv.last(t)
	if s.Hello != "example.com" {
		t.Errorf("EHLO name %q, want the domain of SMTP_FROM", s.Hello)
	}
	if strings.Fields(s.From)[0] != "<noreply@example.com>" || s.Rcpt != "<user@example.com>" {
		t.Errorf("envelope: %q %q", s.From, s.Rcpt)
	}
	header, got := decodeBody(t, s.Data)
	if strings.ReplaceAll(got, "\r\n", "\n") != body {
		t.Errorf("body %q", got)
	}
	if !strings.Contains(header, "Content-Transfer-Encoding: quoted-printable") || !strings.Contains(header, "To: user@example.com") {
		t.Errorf("headers: %s", header)
	}
	var subj string
	for _, l := range strings.Split(header, "\r\n") {
		if v, ok := strings.CutPrefix(l, "Subject: "); ok {
			subj = v
		}
	}
	if dec, err := new(mime.WordDecoder).DecodeHeader(subj); err != nil || dec != subject || !strings.HasPrefix(subj, "=?utf-8?b?") {
		t.Errorf("subject %q -> %q %v", subj, dec, err)
	}
}

func TestSMTPServerErrorIsReturned(t *testing.T) {
	srv := startFakeSMTP(t, "plain", nil, true)
	m := &SMTP{Host: srv.host, Port: srv.port, From: "noreply@example.com", TLS: "none"}
	err := m.Send(context.Background(), "user@example.com", "s", "b")
	if err == nil || !strings.Contains(err.Error(), "recipient rejected") {
		t.Fatalf("want a recipient error, got %v", err)
	}
	if err := (&SMTP{Host: "127.0.0.1", Port: "1", From: "noreply@example.com", TLS: "none"}).Send(context.Background(), "user@example.com", "s", "b"); err == nil {
		t.Fatal("a connection failure must be reported")
	}
}

func TestSMTPImplicitTLS(t *testing.T) {
	cfg, pool := selfSigned(t)
	srv := startFakeSMTP(t, "tls", cfg, false)
	m := &SMTP{Host: srv.host, Port: srv.port, From: "noreply@example.com", TLS: "tls", rootCAs: pool}
	if err := m.Send(context.Background(), "user@example.com", "s", "b"); err != nil {
		t.Fatal(err)
	}
	if s := srv.last(t); !s.TLS || s.Hello != "example.com" {
		t.Errorf("session %+v", s)
	}
	// Without trust in the certificate the connection must fail.
	if err := (&SMTP{Host: srv.host, Port: srv.port, From: "noreply@example.com", TLS: "tls"}).Send(context.Background(), "user@example.com", "s", "b"); err == nil {
		t.Fatal("an untrusted certificate must be rejected")
	}
}

func TestSMTPStartTLSAndAuth(t *testing.T) {
	cfg, pool := selfSigned(t)
	srv := startFakeSMTP(t, "starttls", cfg, false)
	m := &SMTP{Host: srv.host, Port: srv.port, From: "noreply@example.com", TLS: "starttls", User: "mailer", Pass: "pw", rootCAs: pool}
	if err := m.Send(context.Background(), "user@example.com", "s", "b"); err != nil {
		t.Fatal(err)
	}
	s := srv.last(t)
	if !s.TLS || s.Auth != "|mailer|pw" {
		t.Errorf("session %+v", s)
	}
}
