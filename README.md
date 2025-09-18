# golangGlobalDataSanitizationService

A comprehensive, zero-dependency Go module for data sanitization and validation. Built with idiomatic Go principles, this module provides a type-safe, high-performance solution for processing and securing user input.

## Features

- **Zero Dependencies**: Uses only the Go standard library
- **Type Safe**: Function-based rules ensure compile-time safety
- **Concurrent Safe**: Safe for use in goroutines
- **Idiomatic Go**: Follows Go best practices and conventions
- **Comprehensive**: Includes sanitization, validation, and security rules
- **Well Documented**: Full GoDoc documentation with examples

## Installation

```bash
go get github.com/sewox/golangGlobalDataSanitizationService
```

## Quick Start

```go
package main

import (
    "fmt"
    sanitizer "github.com/sewox/golangGlobalDataSanitizationService"
)

func main() {
    // Create a new sanitizer
    s := sanitizer.New()
    input := "  <b>Test!</b>  "

    // Apply rules for processing
    result := s.Process(input,
        sanitizer.Trim,
        sanitizer.StripTags,
        sanitizer.MinLength(3),
    )

    if result.IsValid {
        fmt.Println(result.SanitizedValue) // Output: Test!
    } else {
        for _, err := range result.Errors {
            fmt.Println(err)
        }
    }
}
```

## Usage

### Basic Sanitization

```go
s := sanitizer.New()
result := s.Process("  <script>alert('xss')</script><b>Hello</b>  ",
    sanitizer.Trim,
    sanitizer.StripTags,
    sanitizer.RemoveExtraSpaces,
)
// Result: "Hello"
```

### Validation

```go
s := sanitizer.New()
result := s.Process("user@example.com",
    sanitizer.IsEmail,
    sanitizer.Required,
    sanitizer.MaxLength(50),
)

if result.IsValid {
    fmt.Println("Valid email:", result.SanitizedValue)
} else {
    fmt.Println("Validation errors:", result.Errors)
}
```

### Parameterized Rules

```go
s := sanitizer.New()
result := s.Process("This is a long text",
    sanitizer.Trim,
    sanitizer.MaxLength(10),  // Parameterized rule
    sanitizer.Truncate(15),   // Another parameterized rule
)
```

### Custom Configuration

```go
s := sanitizer.New(
    sanitizer.WithXSSAllowedTags("p", "b", "a", "div"),
    sanitizer.WithXSSAllowedAttrs("href", "title", "class"),
)
```

## Available Rules

### Sanitization Rules

These rules modify the input string:

- `Trim` - Removes leading and trailing whitespace
- `ToLower` - Converts to lowercase
- `ToUpper` - Converts to uppercase
- `StripTags` - Removes HTML/XML tags
- `RemoveExtraSpaces` - Removes multiple consecutive spaces
- `RemoveNewlines` - Removes newline characters
- `RemoveTabs` - Removes tab characters
- `RemoveSpecialChars` - Removes non-alphanumeric characters
- `KeepOnlyAlphanumeric` - Keeps only letters, numbers, and spaces
- `NormalizeWhitespace` - Normalizes whitespace to single spaces
- `CapitalizeFirst` - Capitalizes the first letter
- `CapitalizeWords` - Capitalizes each word
- `RemovePrefix(prefix)` - Removes a specific prefix
- `RemoveSuffix(suffix)` - Removes a specific suffix
- `RemoveSubstring(substring)` - Removes all occurrences of a substring
- `ReplaceSubstring(old, new)` - Replaces substrings
- `Truncate(maxLength)` - Truncates to maximum length
- `TruncateWords(maxWords)` - Truncates to maximum words
- `RemoveLeadingZeros` - Removes leading zeros
- `RemoveTrailingZeros` - Removes trailing zeros
- `NormalizeLineEndings` - Normalizes line endings to Unix style
- `RemoveControlChars` - Removes control characters
- `RemoveNonPrintable` - Removes non-printable characters
- `SqueezeWhitespace` - Removes multiple consecutive whitespace
- `RemoveEmptyLines` - Removes empty lines
- `RemoveDuplicateSpaces` - Removes duplicate spaces
- `RemoveHTMLComments` - Removes HTML comments
- `RemoveScriptTags` - Removes script tags and content
- `RemoveStyleTags` - Removes style tags and content
- `RemoveEmptyTags` - Removes empty HTML tags
- `RemoveAttributes` - Removes all attributes from HTML tags

### Validation Rules

These rules check the input without modifying it:

- `Required` - Checks if string is not empty
- `IsNotEmpty` - Checks if string is not empty after trimming
- `IsEmpty` - Checks if string is empty
- `MinLength(min)` - Checks minimum length
- `MaxLength(max)` - Checks maximum length
- `HasLength(length)` - Checks exact length
- `LengthBetween(min, max)` - Checks length range
- `IsEmail` - Validates email format
- `IsNumeric` - Checks if string contains only digits
- `IsAlpha` - Checks if string contains only letters
- `IsAlphanumeric` - Checks if string contains only alphanumeric characters
- `IsURL` - Validates URL format
- `IsPhoneNumber` - Validates phone number format
- `IsDate` - Validates date format (YYYY-MM-DD)
- `IsTime` - Validates time format (HH:MM:SS)
- `IsDateTime` - Validates datetime format (YYYY-MM-DD HH:MM:SS)
- `IsIPv4` - Validates IPv4 address
- `IsIPv6` - Validates IPv6 address
- `IsCreditCard` - Validates credit card number
- `IsUUID` - Validates UUID format
- `IsJSON` - Validates JSON format
- `IsBase64` - Validates Base64 format
- `IsHex` - Checks if string contains only hexadecimal characters
- `IsASCII` - Checks if string contains only ASCII characters
- `IsPrintable` - Checks if string contains only printable characters
- `StartsWith(prefix)` - Checks if string starts with prefix
- `EndsWith(suffix)` - Checks if string ends with suffix
- `Contains(substring)` - Checks if string contains substring
- `NotContains(substring)` - Checks if string does not contain substring
- `MatchesPattern(pattern)` - Checks if string matches regex pattern
- `NotMatchesPattern(pattern)` - Checks if string does not match regex pattern

### Security Rules

These rules provide security-focused sanitization:

- `EscapeHTML` - Escapes HTML special characters
- `UnescapeHTML` - Unescapes HTML entities
- `RemoveSQLComments` - Removes SQL-style comments
- `RemoveSQLKeywords` - Removes SQL keywords
- `RemoveXSSPatterns` - Removes XSS attack patterns
- `SanitizeFilename` - Sanitizes filenames
- `FilterXSS(sanitizer)` - Advanced XSS filtering (method on sanitizer)

## Result Structure

The `Process` method returns a `Result` struct:

```go
type Result struct {
    SanitizedValue string  // The processed string
    IsValid        bool    // Whether all validations passed
    Errors         []error // Any validation errors
}
```

### Result Methods

- `HasErrors()` - Returns true if there are any errors
- `ErrorMessages()` - Returns error messages as strings
- `ErrorString()` - Returns all error messages joined with newlines
- `String()` - Returns string representation of the result

## Examples

### Email Validation

```go
s := sanitizer.New()
result := s.Process("user@example.com",
    sanitizer.Trim,
    sanitizer.ToLower,
    sanitizer.IsEmail,
    sanitizer.MaxLength(100),
)

if result.IsValid {
    fmt.Println("Valid email:", result.SanitizedValue)
}
```

### HTML Sanitization

```go
s := sanitizer.New()
result := s.Process("<script>alert('xss')</script><p>Hello <b>world</b>!</p>",
    sanitizer.StripTags,
    sanitizer.RemoveExtraSpaces,
    sanitizer.Trim,
)
// Result: "Hello world!"
```

### XSS Protection

```go
s := sanitizer.New(WithXSSAllowedTags("p", "b", "a"))
result := s.Process("<script>alert('xss')</script><p>Safe <b>content</b></p>",
    s.FilterXSS,
)
// Result: "<p>Safe <b>content</b></p>"
```

### SQL Injection Prevention

```go
// IMPORTANT: Use parameterized queries instead of string concatenation
// This is only for cases where parameterized queries are not available

result, _ := sanitizer.EscapeSQL("user'; DROP TABLE users; --")
// Result: "user''; DROP TABLE users; --"
```

## Concurrency

The sanitizer is safe for concurrent use:

```go
s := sanitizer.New()

// Safe to use in multiple goroutines
go func() {
    result := s.Process("input1", sanitizer.Trim, sanitizer.Required)
    // Process result...
}()

go func() {
    result := s.Process("input2", sanitizer.Trim, sanitizer.Required)
    // Process result...
}()
```

## Testing

Run the tests:

```bash
go test ./...
```

Run tests with coverage:

```bash
go test -cover ./...
```

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Security Notice

While this library provides various security features, it's important to note:

1. **SQL Injection**: Always use parameterized queries (prepared statements) instead of string concatenation, even with escaping functions.

2. **XSS Protection**: The `FilterXSS` method provides basic protection, but for production applications, consider using specialized HTML sanitization libraries.

3. **Input Validation**: Always validate and sanitize user input on both client and server sides.

4. **Security Updates**: Keep your dependencies updated and follow security best practices.

## Performance

This library is designed for high performance:

- Zero external dependencies
- Efficient string processing
- Concurrent-safe operations
- Minimal memory allocations

For best performance, reuse sanitizer instances and avoid creating new ones for each operation.
