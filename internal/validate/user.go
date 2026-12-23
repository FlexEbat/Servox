package validate

import (
	"net/mail"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // The standalone Linux binary must accept IANA zones even on a minimal host.
	"unicode/utf8"
)

// UserInput represents a complete local profile. Callers apply existing values
// to absent PATCH fields before checking the result.
type UserInput struct{ Username, DisplayName, Email, Locale, Theme, Timezone string }

var usernamePattern = regexp.MustCompile("^[a-z0-9][a-z0-9._-]{2,31}$")

func Username(raw string) (string, Code) {
	name, c := Text(raw, TextRule{Field: "username", Max: 32, Required: true, Name: true})
	if c != "" {
		return "", c
	}
	name = strings.ToLower(name)
	if !usernamePattern.MatchString(name) {
		return "", "username_invalid"
	}
	return name, ""
}
func User(in UserInput) (UserInput, Code) {
	var c Code
	if in.Username, c = Username(in.Username); c != "" {
		return in, c
	}
	if in.DisplayName, c = Text(in.DisplayName, TextRule{Field: "display_name", Max: 64, Name: true}); c != "" {
		return in, c
	}
	if in.Email, c = Text(in.Email, TextRule{Field: "email", Max: 254, Name: true}); c != "" {
		return in, c
	}
	if in.Email != "" {
		v, e := mail.ParseAddress(in.Email)
		if e != nil || v.Address != in.Email {
			return in, "email_invalid"
		}
	}
	if in.Locale != "ru" && in.Locale != "en" {
		return in, "locale_invalid"
	}
	if in.Theme != "system" && in.Theme != "dark" && in.Theme != "light" {
		return in, "theme_invalid"
	}
	if in.Timezone == "" || in.Timezone == "Local" {
		return in, "timezone_invalid"
	}
	if _, e := time.LoadLocation(in.Timezone); e != nil {
		return in, "timezone_invalid"
	}
	return in, ""
}
func Password(pw, username string) Code {
	n := utf8.RuneCountInString(pw)
	if n < 12 {
		return "password_too_short"
	}
	if n > 128 {
		return "password_too_long"
	}
	if !utf8.ValidString(pw) {
		return "password_invalid"
	}
	if strings.EqualFold(pw, username) {
		return "password_equals_username"
	}
	return ""
}
