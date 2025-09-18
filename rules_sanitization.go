package sanitizer

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CapitalizeFirst capitalizes the first letter of the string.
var CapitalizeFirst Rule = func(value string) (string, error) {
	if value == "" {
		return value, nil
	}
	
	runes := []rune(value)
	if len(runes) == 0 {
		return value, nil
	}
	
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes), nil
}

// CapitalizeWords capitalizes the first letter of each word.
var CapitalizeWords Rule = func(value string) (string, error) {
	if value == "" {
		return value, nil
	}
	
	words := strings.Fields(value)
	for i, word := range words {
		if word != "" {
			runes := []rune(word)
			if len(runes) > 0 {
				runes[0] = unicode.ToUpper(runes[0])
				words[i] = string(runes)
			}
		}
	}
	
	return strings.Join(words, " "), nil
}

// RemovePrefix removes a specific prefix from the string if it exists.
func RemovePrefix(prefix string) Rule {
	return func(value string) (string, error) {
		return strings.TrimPrefix(value, prefix), nil
	}
}

// RemoveSuffix removes a specific suffix from the string if it exists.
func RemoveSuffix(suffix string) Rule {
	return func(value string) (string, error) {
		return strings.TrimSuffix(value, suffix), nil
	}
}

// RemoveSubstring removes all occurrences of a specific substring.
func RemoveSubstring(substring string) Rule {
	return func(value string) (string, error) {
		return strings.ReplaceAll(value, substring, ""), nil
	}
}

// ReplaceSubstring replaces all occurrences of a substring with another string.
func ReplaceSubstring(old, new string) Rule {
	return func(value string) (string, error) {
		return strings.ReplaceAll(value, old, new), nil
	}
}

// Truncate truncates the string to a maximum length and adds an ellipsis if truncated.
func Truncate(maxLength int) Rule {
	return func(value string) (string, error) {
		if utf8.RuneCountInString(value) <= maxLength {
			return value, nil
		}
		
		runes := []rune(value)
		if maxLength <= 3 {
			return string(runes[:maxLength]), nil
		}
		
		return string(runes[:maxLength-3]) + "...", nil
	}
}

// TruncateWords truncates the string to a maximum number of words.
func TruncateWords(maxWords int) Rule {
	return func(value string) (string, error) {
		words := strings.Fields(value)
		if len(words) <= maxWords {
			return value, nil
		}
		
		return strings.Join(words[:maxWords], " ") + "...", nil
	}
}

// RemoveLeadingZeros removes leading zeros from numeric strings.
var RemoveLeadingZeros Rule = func(value string) (string, error) {
	return strings.TrimLeft(value, "0"), nil
}

// RemoveTrailingZeros removes trailing zeros from numeric strings.
var RemoveTrailingZeros Rule = func(value string) (string, error) {
	return strings.TrimRight(value, "0"), nil
}

// NormalizeLineEndings normalizes different line ending formats to Unix style (\n).
var NormalizeLineEndings Rule = func(value string) (string, error) {
	// Replace Windows (\r\n) and old Mac (\r) line endings with Unix (\n)
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return value, nil
}

// RemoveControlChars removes all control characters except newlines and tabs.
var RemoveControlChars Rule = func(value string) (string, error) {
	var result strings.Builder
	for _, r := range value {
		// Keep printable characters, spaces, newlines, and tabs
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == ' ' {
			result.WriteRune(r)
		}
	}
	return result.String(), nil
}

// RemoveNonPrintable removes all non-printable characters.
var RemoveNonPrintable Rule = func(value string) (string, error) {
	var result strings.Builder
	for _, r := range value {
		if unicode.IsPrint(r) {
			result.WriteRune(r)
		}
	}
	return result.String(), nil
}

// SqueezeWhitespace removes multiple consecutive whitespace characters and replaces them with single spaces.
var SqueezeWhitespace Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`\s+`)
	return re.ReplaceAllString(value, " "), nil
}

// RemoveEmptyLines removes empty lines from multi-line text.
var RemoveEmptyLines Rule = func(value string) (string, error) {
	lines := strings.Split(value, "\n")
	var result []string
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			result = append(result, line)
		}
	}
	return strings.Join(result, "\n"), nil
}

// RemoveDuplicateSpaces removes multiple consecutive spaces and replaces them with single spaces.
var RemoveDuplicateSpaces Rule = func(value string) (string, error) {
	re := regexp.MustCompile(` {2,}`)
	return re.ReplaceAllString(value, " "), nil
}

// RemoveHTMLComments removes HTML comments from the string.
var RemoveHTMLComments Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`<!--.*?-->`)
	return re.ReplaceAllString(value, ""), nil
}

// RemoveScriptTags removes script tags and their content from HTML.
var RemoveScriptTags Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`(?i)<script[^>]*>.*?</script>`)
	return re.ReplaceAllString(value, ""), nil
}

// RemoveStyleTags removes style tags and their content from HTML.
var RemoveStyleTags Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`(?i)<style[^>]*>.*?</style>`)
	return re.ReplaceAllString(value, ""), nil
}

// RemoveEmptyTags removes empty HTML tags from the string.
var RemoveEmptyTags Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`<[^>]*></[^>]*>`)
	return re.ReplaceAllString(value, ""), nil
}

// RemoveAttributes removes all attributes from HTML tags.
var RemoveAttributes Rule = func(value string) (string, error) {
	re := regexp.MustCompile(`<([^>]+?)(\s[^>]*?)>`)
	return re.ReplaceAllStringFunc(value, func(match string) string {
		re2 := regexp.MustCompile(`<([^>]+?)(\s[^>]*?)>`)
		matches := re2.FindStringSubmatch(match)
		if len(matches) > 1 {
			return "<" + matches[1] + ">"
		}
		return match
	}), nil
}
