package console

import (
	"net/url"
	"strings"
)

// ResourceURL preserves clean resource paths but never exposes URL credentials,
// query parameters or fragments in pickers, inspector fields or clipboard text.
func ResourceURL(raw string) string {
	text := strings.TrimSpace(SafeText(raw))
	u, err := url.Parse(text)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return ""
	}
	if u.User != nil || strings.ContainsAny(text, "?#") {
		return u.Scheme + "://" + u.Host
	}
	return text
}
