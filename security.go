package sanitizer

import (
	"fmt"
	"html"
	"regexp"
	"strings"
)

// FilterXSS removes potentially dangerous HTML/JavaScript content from the input string.
// It uses a whitelist approach to allow only safe HTML tags and attributes.
// The allowed tags and attributes are configured through the Sanitizer's options.
func (s *Sanitizer) FilterXSS(value string) (string, error) {
	s.mu.RLock()
	allowedTags := s.xssAllowedTags
	allowedAttrs := s.xssAllowedAttrs
	s.mu.RUnlock()

	// Remove script tags and their content
	value = regexp.MustCompile(`(?i)<script[^>]*>.*?</script>`).ReplaceAllString(value, "")
	
	// Remove style tags and their content
	value = regexp.MustCompile(`(?i)<style[^>]*>.*?</style>`).ReplaceAllString(value, "")
	
	// Remove javascript: and data: URLs
	value = regexp.MustCompile(`(?i)(javascript|data):`).ReplaceAllString(value, "")
	
	// Remove on* event handlers
	value = regexp.MustCompile(`(?i)\s+on\w+\s*=\s*["'][^"']*["']`).ReplaceAllString(value, "")
	
	// Process HTML tags
	value = s.processHTMLTags(value, allowedTags, allowedAttrs)
	
	return value, nil
}

// EscapeSQL escapes special characters in a string to prevent SQL injection.
// 
// IMPORTANT SECURITY NOTE: This function provides basic escaping for simple cases,
// but it is NOT a complete solution for SQL injection prevention. The proper
// and recommended way to prevent SQL injection is to use parameterized queries
// (prepared statements) with placeholders instead of string concatenation.
// 
// This function should only be used as a last resort when parameterized queries
// are not available, and even then, it should be combined with other security
// measures and proper input validation.
//
// Example of proper SQL injection prevention:
//   // GOOD: Use parameterized queries
//   db.Query("SELECT * FROM users WHERE id = ?", userID)
//   
//   // BAD: String concatenation (even with escaping)
//   query := "SELECT * FROM users WHERE id = " + EscapeSQL(userID)
func EscapeSQL(value string) (string, error) {
	// Escape single quotes by doubling them
	value = strings.ReplaceAll(value, "'", "''")
	
	// Escape backslashes
	value = strings.ReplaceAll(value, "\\", "\\\\")
	
	// Escape null bytes
	value = strings.ReplaceAll(value, "\x00", "")
	
	// Escape control characters
	value = strings.ReplaceAll(value, "\n", "\\n")
	value = strings.ReplaceAll(value, "\r", "\\r")
	value = strings.ReplaceAll(value, "\t", "\\t")
	
	return value, nil
}

// EscapeHTML escapes HTML special characters to prevent XSS attacks.
var EscapeHTML Rule = func(value string) (string, error) {
	return html.EscapeString(value), nil
}

// UnescapeHTML unescapes HTML entities back to their original characters.
var UnescapeHTML Rule = func(value string) (string, error) {
	return html.UnescapeString(value), nil
}

// RemoveSQLComments removes SQL-style comments from the input string.
var RemoveSQLComments Rule = func(value string) (string, error) {
	// Remove single-line comments (--)
	value = regexp.MustCompile(`--.*$`).ReplaceAllString(value, "")
	
	// Remove multi-line comments (/* */)
	value = regexp.MustCompile(`/\*.*?\*/`).ReplaceAllString(value, "")
	
	return value, nil
}

// RemoveSQLKeywords removes common SQL keywords that could be used in injection attacks.
var RemoveSQLKeywords Rule = func(value string) (string, error) {
	sqlKeywords := []string{
		"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER",
		"UNION", "OR", "AND", "WHERE", "FROM", "INTO", "VALUES", "SET",
		"EXEC", "EXECUTE", "SP_", "XP_", "SHUTDOWN", "RESTORE", "BACKUP",
	}
	
	value = strings.ToUpper(value)
	for _, keyword := range sqlKeywords {
		value = strings.ReplaceAll(value, keyword, "")
	}
	
	return value, nil
}

// RemoveXSSPatterns removes common XSS attack patterns from the input string.
var RemoveXSSPatterns Rule = func(value string) (string, error) {
	// Remove javascript: URLs
	value = regexp.MustCompile(`(?i)javascript:`).ReplaceAllString(value, "")
	
	// Remove data: URLs
	value = regexp.MustCompile(`(?i)data:`).ReplaceAllString(value, "")
	
	// Remove vbscript: URLs
	value = regexp.MustCompile(`(?i)vbscript:`).ReplaceAllString(value, "")
	
	// Remove on* event handlers
	value = regexp.MustCompile(`(?i)\s+on\w+\s*=\s*["'][^"']*["']`).ReplaceAllString(value, "")
	
	// Remove expression() in CSS
	value = regexp.MustCompile(`(?i)expression\s*\(`).ReplaceAllString(value, "")
	
	// Remove eval() function calls
	value = regexp.MustCompile(`(?i)eval\s*\(`).ReplaceAllString(value, "")
	
	return value, nil
}

// SanitizeFilename removes or replaces dangerous characters from filenames.
var SanitizeFilename Rule = func(value string) (string, error) {
	// Remove or replace dangerous characters
	dangerousChars := []string{
		"..", "/", "\\", ":", "*", "?", "\"", "<", ">", "|",
		"\x00", "\x01", "\x02", "\x03", "\x04", "\x05", "\x06", "\x07",
		"\x08", "\x09", "\x0a", "\x0b", "\x0c", "\x0d", "\x0e", "\x0f",
	}
	
	for _, char := range dangerousChars {
		value = strings.ReplaceAll(value, char, "_")
	}
	
	// Remove leading/trailing dots and spaces
	value = strings.Trim(value, ". ")
	
	// Ensure filename is not empty
	if value == "" {
		value = "unnamed"
	}
	
	return value, nil
}

// processHTMLTags processes HTML tags and removes/escapes dangerous content.
func (s *Sanitizer) processHTMLTags(value string, allowedTags, allowedAttrs map[string]bool) string {
	// Find all HTML tags
	tagRegex := regexp.MustCompile(`<[^>]*>`)
	
	return tagRegex.ReplaceAllStringFunc(value, func(match string) string {
		// Extract tag name
		tagNameRegex := regexp.MustCompile(`<(\w+)`)
		tagMatch := tagNameRegex.FindStringSubmatch(match)
		if len(tagMatch) < 2 {
			return "" // Remove malformed tags
		}
		
		tagName := strings.ToLower(tagMatch[1])
		
		// Check if tag is allowed
		if !allowedTags[tagName] {
			return "" // Remove disallowed tags
		}
		
		// Process attributes
		attrRegex := regexp.MustCompile(`(\w+)\s*=\s*["']([^"']*)["']`)
		attributes := attrRegex.FindAllStringSubmatch(match, -1)
		
		var allowedAttrsList []string
		for _, attr := range attributes {
			if len(attr) >= 3 {
				attrName := strings.ToLower(attr[1])
				attrValue := attr[2]
				
				if allowedAttrs[attrName] {
					// Escape attribute value
					attrValue = html.EscapeString(attrValue)
					allowedAttrsList = append(allowedAttrsList, fmt.Sprintf(`%s="%s"`, attrName, attrValue))
				}
			}
		}
		
		// Reconstruct the tag
		if len(allowedAttrsList) > 0 {
			return fmt.Sprintf(`<%s %s>`, tagName, strings.Join(allowedAttrsList, " "))
		}
		
		return fmt.Sprintf(`<%s>`, tagName)
	})
}
