package sanitizer

import (
	"fmt"
	"strings"
)

// Result holds the outcome of a Process operation.
// It contains the sanitized value, validation status, and any errors encountered.
type Result struct {
	// SanitizedValue is the processed string after applying sanitization rules
	SanitizedValue string
	// IsValid indicates whether all validation rules passed
	IsValid bool
	// Errors contains any validation errors that occurred during processing
	Errors []error
}

// HasErrors returns true if the result contains any errors.
func (r Result) HasErrors() bool {
	return len(r.Errors) > 0
}

// ErrorMessages returns a slice of error messages as strings.
func (r Result) ErrorMessages() []string {
	messages := make([]string, len(r.Errors))
	for i, err := range r.Errors {
		messages[i] = err.Error()
	}
	return messages
}

// ErrorString returns all error messages joined with newlines.
func (r Result) ErrorString() string {
	return strings.Join(r.ErrorMessages(), "\n")
}

// String returns a string representation of the result.
// If valid, it returns the sanitized value.
// If invalid, it returns the sanitized value followed by error messages.
func (r Result) String() string {
	if r.IsValid {
		return r.SanitizedValue
	}
	return fmt.Sprintf("%s\nErrors: %s", r.SanitizedValue, r.ErrorString())
}
