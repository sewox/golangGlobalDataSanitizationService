package sanitizer

import (
	"sync"
)

// Sanitizer is the main engine for processing data. It is safe for concurrent use.
// The sanitizer applies a series of rules to input strings, performing both
// sanitization (data modification) and validation (data checking) operations.
type Sanitizer struct {
	mu              sync.RWMutex
	xssAllowedTags  map[string]bool
	xssAllowedAttrs map[string]bool
}

// New creates a new Sanitizer instance with the provided options.
// If no options are provided, a sanitizer with default settings is returned.
//
// Example:
//   s := sanitizer.New()
//   s := sanitizer.New(sanitizer.WithXSSAllowedTags("p", "b", "a"))
func New(options ...Option) *Sanitizer {
	s := &Sanitizer{
		xssAllowedTags:  make(map[string]bool),
		xssAllowedAttrs: make(map[string]bool),
	}

	// Apply default settings
	s.xssAllowedTags["p"] = true
	s.xssAllowedTags["b"] = true
	s.xssAllowedTags["i"] = true
	s.xssAllowedTags["em"] = true
	s.xssAllowedTags["strong"] = true
	s.xssAllowedTags["br"] = true

	s.xssAllowedAttrs["href"] = true
	s.xssAllowedAttrs["title"] = true
	s.xssAllowedAttrs["alt"] = true

	// Apply provided options
	for _, option := range options {
		option(s)
	}

	return s
}

// Process applies a series of rules to the input value and returns a Result.
// Rules are applied sequentially. If a validation rule fails, processing
// continues with remaining sanitization rules, but the validation error
// is collected in the result.
//
// The method is safe for concurrent use.
//
// Example:
//   result := s.Process("  <b>Test!</b>  ", Trim, StripTags, MinLength(3))
func (s *Sanitizer) Process(value string, rules ...Rule) Result {
	result := Result{
		SanitizedValue: value,
		IsValid:        true,
		Errors:         make([]error, 0),
	}

	for _, rule := range rules {
		sanitizedValue, err := rule(result.SanitizedValue)
		result.SanitizedValue = sanitizedValue

		if err != nil {
			result.IsValid = false
			result.Errors = append(result.Errors, err)
		}
	}

	return result
}
