package validate

import (
	"strings"
	"testing"
)

func TestS2_2PasswordPolicy(t *testing.T) {
	for _, c := range []struct {
		p, n string
		want Code
	}{{strings.Repeat("🙂", 11), "other", "password_too_short"}, {strings.Repeat("🙂", 12), "other", ""}, {strings.Repeat("🙂", 128), "other", ""}, {strings.Repeat("🙂", 129), "other", "password_too_long"}, {"abcdefghijkl", "abcdefghijkl", "password_equals_username"}, {strings.Repeat("q", 12) + "\xff", "other", "password_invalid"}} {
		if got := Password(c.p, c.n); got != c.want {
			t.Fatalf("code %q, want %q", got, c.want)
		}
	}
}
func TestS2_12ProfileValidation(t *testing.T) {
	ok := UserInput{Username: "  OPeRaTor  ", DisplayName: "  Rene\u0301  ", Email: "one@example.test", Locale: "en", Theme: "dark", Timezone: "Europe/Amsterdam"}
	u, c := User(ok)
	if c != "" || u.Username != "operator" || u.DisplayName != "René" {
		t.Fatalf("%+v %s", u, c)
	}
	for _, tc := range []struct {
		change func(*UserInput)
		code   Code
	}{{func(u *UserInput) { u.Username = "" }, "username_required"}, {func(u *UserInput) { u.Username = "ab" }, "username_invalid"}, {func(u *UserInput) { u.Username = "e\u0301xample" }, "username_invalid"}, {func(u *UserInput) { u.Username = strings.Repeat("a", 33) }, "username_too_long"}, {func(u *UserInput) { u.DisplayName = strings.Repeat("d", 65) }, "display_name_too_long"}, {func(u *UserInput) { u.Email = strings.Repeat("e", 255) }, "email_too_long"}, {func(u *UserInput) { u.Email = "invalid" }, "email_invalid"}, {func(u *UserInput) { u.Email = "Other <x@example.test>" }, "email_invalid"}, {func(u *UserInput) { u.Theme = "blue" }, "theme_invalid"}, {func(u *UserInput) { u.Locale = "xx" }, "locale_invalid"}, {func(u *UserInput) { u.Timezone = "Unknown/Zone" }, "timezone_invalid"}, {func(u *UserInput) { u.Timezone = "Local" }, "timezone_invalid"}, {func(u *UserInput) { u.Timezone = "" }, "timezone_invalid"}} {
		test := ok
		tc.change(&test)
		if _, c := User(test); c != tc.code {
			t.Fatalf("got %s want %s", c, tc.code)
		}
	}
	for _, name := range []string{"abc", strings.Repeat("a", 32), "a._-09"} {
		for _, theme := range []string{"system", "light", "dark"} {
			if _, c := User(UserInput{Username: name, Locale: "ru", Theme: theme, Timezone: "UTC"}); c != "" {
				t.Fatal(c)
			}
		}
	}
}
