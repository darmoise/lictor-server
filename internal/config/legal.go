package config

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of the optional legal and contact information.
const (
	maxLegalLinks     = 6
	maxLegalLinksLen  = 2000 // bytes of the whole LICTOR_LEGAL_LINKS value
	maxLegalNameRunes = 40
	maxLegalURLLen    = 300
	maxSellerRunes    = 200
	maxEmailLen       = 254
)

var supportEmailRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// LegalLink is one footer link (an offer, a privacy policy, ...).
type LegalLink struct {
	Name string
	URL  string
}

// Legal is the optional information shown in the page footer and in emails.
// The zero value disables all of it.
type Legal struct {
	Links        []LegalLink
	SellerInfo   string
	SupportEmail string
}

// Empty reports whether nothing is configured.
func (l Legal) Empty() bool {
	return len(l.Links) == 0 && l.SellerInfo == "" && l.SupportEmail == ""
}

// forbiddenText reports whether s holds a character that is not allowed in
// legal values: quotes, backslash, semicolon, controls, format (bidi) and
// line/paragraph separators.
func forbiddenText(s string) bool {
	for _, r := range s {
		if r == '\'' || r == '"' || r == '\\' || r == ';' || r == ' ' || r == ' ' ||
			unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// ParseLegalLinks parses LICTOR_LEGAL_LINKS: "Name|https://url;Name|https://url".
func ParseLegalLinks(s string) ([]LegalLink, error) {
	const hint = "LICTOR_LEGAL_LINKS must look like Name|https://example.com/page;Name2|https://example.com/page2 (at most 6 links, https only, no quotes, backslashes or controls inside values)"
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s) > maxLegalLinksLen {
		return nil, errors.New("LICTOR_LEGAL_LINKS is too long (at most 2000 bytes)")
	}
	var out []LegalLink
	for _, item := range strings.Split(s, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, link, ok := strings.Cut(item, "|")
		name, link = strings.TrimSpace(name), strings.TrimSpace(link)
		if !ok || name == "" || link == "" || strings.Contains(link, "|") {
			return nil, errors.New(hint)
		}
		if n := utf8.RuneCountInString(name); n < 1 || n > maxLegalNameRunes {
			return nil, errors.New("LICTOR_LEGAL_LINKS: a link name must have 1 to 40 characters")
		}
		if forbiddenText(name) || forbiddenText(link) {
			return nil, errors.New(hint)
		}
		if len(link) > maxLegalURLLen || strings.ContainsFunc(link, unicode.IsSpace) {
			return nil, errors.New("LICTOR_LEGAL_LINKS: a link URL must be at most 300 bytes without spaces")
		}
		u, err := url.Parse(link)
		if err != nil || strings.ToLower(u.Scheme) != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
			return nil, errors.New("LICTOR_LEGAL_LINKS: every URL must be an absolute https URL with a host and without credentials")
		}
		out = append(out, LegalLink{Name: name, URL: link})
		if len(out) > maxLegalLinks {
			return nil, errors.New("LICTOR_LEGAL_LINKS: at most 6 links are allowed")
		}
	}
	return out, nil
}

// ParseSellerInfo validates LICTOR_SELLER_INFO: one line, 1 to 200 characters.
func ParseSellerInfo(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if n := utf8.RuneCountInString(s); n > maxSellerRunes {
		return "", errors.New("LICTOR_SELLER_INFO must have at most 200 characters")
	}
	if forbiddenText(s) {
		return "", errors.New("LICTOR_SELLER_INFO must not contain quotes, backslashes, semicolons or control characters")
	}
	return s, nil
}

// ParseSupportEmail validates LICTOR_SUPPORT_EMAIL (ASCII addresses only).
func ParseSupportEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if len(s) > maxEmailLen || !supportEmailRe.MatchString(s) {
		return "", errors.New("LICTOR_SUPPORT_EMAIL must be a plain ASCII address such as support@example.com")
	}
	return s, nil
}

// LoadLegal reads and validates the three legal variables. The error names the
// variable but never repeats the value.
func LoadLegal(g Getenv) (Legal, error) {
	var l Legal
	var errs []string
	var err error
	if l.Links, err = ParseLegalLinks(g("LICTOR_LEGAL_LINKS")); err != nil {
		errs = append(errs, err.Error())
	}
	if l.SellerInfo, err = ParseSellerInfo(g("LICTOR_SELLER_INFO")); err != nil {
		errs = append(errs, err.Error())
	}
	if l.SupportEmail, err = ParseSupportEmail(g("LICTOR_SUPPORT_EMAIL")); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return Legal{}, errors.New(strings.Join(errs, "; "))
	}
	return l, nil
}
