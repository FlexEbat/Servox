package main

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var subject = regexp.MustCompile(`^(feat|fix|test|refactor|chore|docs)\([a-z0-9][a-z0-9-]*\): ([a-z].*)$`)

func Validate(message string) error {
	line, _, _ := strings.Cut(strings.ReplaceAll(message, "\r\n", "\n"), "\n")
	if strings.HasPrefix(line, "Merge ") && strings.TrimSpace(line[6:]) != "" {
		return nil
	}
	if strings.HasPrefix(line, `Revert "`) && strings.HasSuffix(line, `"`) && len(line) > len(`Revert ""`) {
		return nil
	}
	parts := subject.FindStringSubmatch(line)
	if parts == nil {
		return fmt.Errorf("expected type(scope): lowercase imperative summary")
	}
	summary := parts[2]
	if !utf8.ValidString(summary) || strings.TrimSpace(summary) != summary || strings.HasSuffix(summary, ".") || utf8.RuneCountInString(summary) > 50 || strings.ContainsAny(summary, "\r\t") {
		return fmt.Errorf("summary must be at most 50 characters, without a closing period or padded whitespace")
	}
	return nil
}
