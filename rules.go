package sanitizer

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Rule is a function type that processes a string value.
// It returns the processed string and an error (if validation fails).
// For sanitization rules, the error should be nil and the string should be modified.
// For validation rules, the error should be non-nil if validation fails.
type Rule func(value string) (string, error)

// Trim removes leading and trailing whitespace from the input string.
var Trim Rule = func(value string) (string, error) {
	return strings.TrimSpace(value), nil
}

// ToLower converts the input string to lowercase.
var ToLower Rule = func(value string) (string, error) {
	return strings.ToLower(value), nil
}

// ToUpper converts the input string to uppercase.
var ToUpper Rule = func(value string) (string, error) {
	return strings.ToUpper(value), nil
}

// StripTags removes all HTML/XML tags from the input string.
var StripTags Rule = func(value string) (string, error) {
	// Remove script and style tags with their content first
	value = regexp.MustCompile(`(?i)<script[^>]*>.*?</script>`).ReplaceAllString(value, "")
	value = regexp.MustCompile(`(?i)<style[^>]*>.*?</style>`).ReplaceAllString(value, "")
	
	// Then remove all remaining HTML tags
	re := regexp.MustCompile(`<[^>]*>`)
	return re.ReplaceAllString(value, ""), nil
}

// RemoveExtraSpaces removes multiple consecutive spaces and replaces them with single spaces.
var RemoveExtraSpaces Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`\s+`)
	return strings.TrimSpace(re.ReplaceAllString(value, " ")), nil
}

// RemoveNewlines removes all newline characters from the input string.
var RemoveNewlines Rule = func(value string) (string, error) {
	return strings.ReplaceAll(strings.ReplaceAll(value, "\n", ""), "\r", ""), nil
}

// RemoveTabs removes all tab characters from the input string.
var RemoveTabs Rule = func(value string) (string, error) {
	return strings.ReplaceAll(value, "\t", ""), nil
}

// RemoveSpecialChars removes all non-alphanumeric characters except spaces.
var RemoveSpecialChars Rule = func(value string) (string, error) {
	var result strings.Builder
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) {
			result.WriteRune(r)
		}
	}
	return result.String(), nil
}

// KeepOnlyAlphanumeric removes all characters except letters, numbers, and spaces.
var KeepOnlyAlphanumeric Rule = func(value string) (string, error) {
	var result strings.Builder
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) {
			result.WriteRune(r)
		}
	}
	return result.String(), nil
}

// NormalizeWhitespace normalizes all whitespace characters to single spaces.
var NormalizeWhitespace Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`\s+`)
	return re.ReplaceAllString(value, " "), nil
}

// MinLength returns a validation rule that checks if a string's length meets a minimum requirement.
func MinLength(min int) Rule {
	return func(value string) (string, error) {
		length := utf8.RuneCountInString(value)
		if length < min {
			return value, fmt.Errorf("length must be at least %d characters", min)
		}
		return value, nil
	}
}

// MaxLength returns a validation rule that checks if a string's length is within a maximum limit.
func MaxLength(max int) Rule {
	return func(value string) (string, error) {
		length := utf8.RuneCountInString(value)
		if length > max {
			return value, fmt.Errorf("length must not exceed %d characters", max)
		}
		return value, nil
	}
}

// Required returns a validation rule that checks if a string is not empty.
var Required Rule = func(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return value, fmt.Errorf("value is required")
	}
	return value, nil
}

// IsEmail returns a validation rule that checks if a string is a valid email address.
var IsEmail Rule = func(value string) (string, error) {
	emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
	if !emailRegex.MatchString(value) {
		return value, fmt.Errorf("invalid email format")
	}
	return value, nil
}

// IsNumeric returns a validation rule that checks if a string contains only numeric characters.
var IsNumeric Rule = func(value string) (string, error) {
	if value == "" {
		return value, fmt.Errorf("value cannot be empty")
	}
	for _, r := range value {
		if !unicode.IsDigit(r) {
			return value, fmt.Errorf("value must contain only numeric characters")
		}
	}
	return value, nil
}

// IsAlpha returns a validation rule that checks if a string contains only alphabetic characters.
var IsAlpha Rule = func(value string) (string, error) {
	if value == "" {
		return value, fmt.Errorf("value cannot be empty")
	}
	for _, r := range value {
		if !unicode.IsLetter(r) {
			return value, fmt.Errorf("value must contain only alphabetic characters")
		}
	}
	return value, nil
}

// IsAlphanumeric returns a validation rule that checks if a string contains only alphanumeric characters.
var IsAlphanumeric Rule = func(value string) (string, error) {
	if value == "" {
		return value, fmt.Errorf("value cannot be empty")
	}
	for _, r := range value {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return value, fmt.Errorf("value must contain only alphanumeric characters")
		}
	}
	return value, nil
}

// MatchesPattern returns a validation rule that checks if a string matches a regular expression pattern.
func MatchesPattern(pattern string) Rule {
	regex := regexp.MustCompile(pattern)
	return func(value string) (string, error) {
		if !regex.MatchString(value) {
			return value, fmt.Errorf("value does not match required pattern")
		}
		return value, nil
	}
}

// NotMatchesPattern returns a validation rule that checks if a string does not match a regular expression pattern.
func NotMatchesPattern(pattern string) Rule {
	regex := regexp.MustCompile(pattern)
	return func(value string) (string, error) {
		if regex.MatchString(value) {
			return value, fmt.Errorf("value matches forbidden pattern")
		}
		return value, nil
	}
}
