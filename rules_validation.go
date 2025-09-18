package sanitizer

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsNotEmpty returns a validation rule that checks if a string is not empty after trimming.
var IsNotEmpty Rule = func(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return value, fmt.Errorf("value cannot be empty")
	}
	return value, nil
}

// IsEmpty returns a validation rule that checks if a string is empty.
var IsEmpty Rule = func(value string) (string, error) {
	if strings.TrimSpace(value) != "" {
		return value, fmt.Errorf("value must be empty")
	}
	return value, nil
}

// HasLength returns a validation rule that checks if a string has exactly the specified length.
func HasLength(length int) Rule {
	return func(value string) (string, error) {
		actualLength := utf8.RuneCountInString(value)
		if actualLength != length {
			return value, fmt.Errorf("length must be exactly %d characters, got %d", length, actualLength)
		}
		return value, nil
	}
}

// LengthBetween returns a validation rule that checks if a string's length is between min and max (inclusive).
func LengthBetween(min, max int) Rule {
	return func(value string) (string, error) {
		length := utf8.RuneCountInString(value)
		if length < min || length > max {
			return value, fmt.Errorf("length must be between %d and %d characters, got %d", min, max, length)
		}
		return value, nil
	}
}

// StartsWith returns a validation rule that checks if a string starts with a specific prefix.
func StartsWith(prefix string) Rule {
	return func(value string) (string, error) {
		if !strings.HasPrefix(value, prefix) {
			return value, fmt.Errorf("value must start with '%s'", prefix)
		}
		return value, nil
	}
}

// EndsWith returns a validation rule that checks if a string ends with a specific suffix.
func EndsWith(suffix string) Rule {
	return func(value string) (string, error) {
		if !strings.HasSuffix(value, suffix) {
			return value, fmt.Errorf("value must end with '%s'", suffix)
		}
		return value, nil
	}
}

// Contains returns a validation rule that checks if a string contains a specific substring.
func Contains(substring string) Rule {
	return func(value string) (string, error) {
		if !strings.Contains(value, substring) {
			return value, fmt.Errorf("value must contain '%s'", substring)
		}
		return value, nil
	}
}

// NotContains returns a validation rule that checks if a string does not contain a specific substring.
func NotContains(substring string) Rule {
	return func(value string) (string, error) {
		if strings.Contains(value, substring) {
			return value, fmt.Errorf("value must not contain '%s'", substring)
		}
		return value, nil
	}
}

// IsURL returns a validation rule that checks if a string is a valid URL.
var IsURL Rule = func(value string) (string, error) {
	urlRegex := regexp.MustCompile(`^https?://[^\s/$.?#].[^\s]*$`)
	if !urlRegex.MatchString(value) {
		return value, fmt.Errorf("invalid URL format")
	}
	return value, nil
}

// IsPhoneNumber returns a validation rule that checks if a string is a valid phone number.
var IsPhoneNumber Rule = func(value string) (string, error) {
	phoneRegex := regexp.MustCompile(`^[\+]?[1-9][\d]{0,15}$`)
	if !phoneRegex.MatchString(value) {
		return value, fmt.Errorf("invalid phone number format")
	}
	return value, nil
}

// IsDate returns a validation rule that checks if a string is a valid date in YYYY-MM-DD format.
var IsDate Rule = func(value string) (string, error) {
	dateRegex := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	if !dateRegex.MatchString(value) {
		return value, fmt.Errorf("invalid date format, expected YYYY-MM-DD")
	}
	return value, nil
}

// IsTime returns a validation rule that checks if a string is a valid time in HH:MM:SS format.
var IsTime Rule = func(value string) (string, error) {
	timeRegex := regexp.MustCompile(`^\d{2}:\d{2}:\d{2}$`)
	if !timeRegex.MatchString(value) {
		return value, fmt.Errorf("invalid time format, expected HH:MM:SS")
	}
	return value, nil
}

// IsDateTime returns a validation rule that checks if a string is a valid datetime in YYYY-MM-DD HH:MM:SS format.
var IsDateTime Rule = func(value string) (string, error) {
	datetimeRegex := regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$`)
	if !datetimeRegex.MatchString(value) {
		return value, fmt.Errorf("invalid datetime format, expected YYYY-MM-DD HH:MM:SS")
	}
	return value, nil
}

// IsIPv4 returns a validation rule that checks if a string is a valid IPv4 address.
var IsIPv4 Rule = func(value string) (string, error) {
	ipv4Regex := regexp.MustCompile(`^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)
	if !ipv4Regex.MatchString(value) {
		return value, fmt.Errorf("invalid IPv4 address format")
	}
	return value, nil
}

// IsIPv6 returns a validation rule that checks if a string is a valid IPv6 address.
var IsIPv6 Rule = func(value string) (string, error) {
	ipv6Regex := regexp.MustCompile(`^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$`)
	if !ipv6Regex.MatchString(value) {
		return value, fmt.Errorf("invalid IPv6 address format")
	}
	return value, nil
}

// IsCreditCard returns a validation rule that checks if a string is a valid credit card number.
var IsCreditCard Rule = func(value string) (string, error) {
	// Remove spaces and dashes
	cleaned := strings.ReplaceAll(strings.ReplaceAll(value, " ", ""), "-", "")
	
	// Check if it's all digits and has valid length
	if !regexp.MustCompile(`^\d{13,19}$`).MatchString(cleaned) {
		return value, fmt.Errorf("invalid credit card number format")
	}
	
	// Luhn algorithm validation
	if !isValidLuhn(cleaned) {
		return value, fmt.Errorf("invalid credit card number")
	}
	
	return value, nil
}

// IsUUID returns a validation rule that checks if a string is a valid UUID.
var IsUUID Rule = func(value string) (string, error) {
	uuidRegex := regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	if !uuidRegex.MatchString(value) {
		return value, fmt.Errorf("invalid UUID format")
	}
	return value, nil
}

// IsJSON returns a validation rule that checks if a string is valid JSON.
var IsJSON Rule = func(value string) (string, error) {
	// Simple JSON validation - checks for basic structure
	value = strings.TrimSpace(value)
	if value == "" {
		return value, fmt.Errorf("empty JSON string")
	}
	
	// Check if it starts and ends with valid JSON delimiters
	if !((strings.HasPrefix(value, "{") && strings.HasSuffix(value, "}")) ||
		(strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]"))) {
		return value, fmt.Errorf("invalid JSON format")
	}
	
	return value, nil
}

// IsBase64 returns a validation rule that checks if a string is valid Base64.
var IsBase64 Rule = func(value string) (string, error) {
	base64Regex := regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
	if !base64Regex.MatchString(value) {
		return value, fmt.Errorf("invalid Base64 format")
	}
	return value, nil
}

// IsHex returns a validation rule that checks if a string contains only hexadecimal characters.
var IsHex Rule = func(value string) (string, error) {
	hexRegex := regexp.MustCompile(`^[0-9a-fA-F]+$`)
	if !hexRegex.MatchString(value) {
		return value, fmt.Errorf("value must contain only hexadecimal characters")
	}
	return value, nil
}

// IsASCII returns a validation rule that checks if a string contains only ASCII characters.
var IsASCII Rule = func(value string) (string, error) {
	for _, r := range value {
		if r > 127 {
			return value, fmt.Errorf("value must contain only ASCII characters")
		}
	}
	return value, nil
}

// IsPrintable returns a validation rule that checks if a string contains only printable characters.
var IsPrintable Rule = func(value string) (string, error) {
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return value, fmt.Errorf("value must contain only printable characters")
		}
	}
	return value, nil
}

// isValidLuhn implements the Luhn algorithm for credit card validation.
func isValidLuhn(number string) bool {
	sum := 0
	alternate := false
	
	// Process digits from right to left
	for i := len(number) - 1; i >= 0; i-- {
		digit := int(number[i] - '0')
		
		if alternate {
			digit *= 2
			if digit > 9 {
				digit = (digit % 10) + 1
			}
		}
		
		sum += digit
		alternate = !alternate
	}
	
	return sum%10 == 0
}
