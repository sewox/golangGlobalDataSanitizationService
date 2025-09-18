package sanitizer

import (
	"fmt"
)

// ExampleNew demonstrates how to create a new Sanitizer instance.
func ExampleNew() {
	// Create a sanitizer with default settings
	s := New()
	fmt.Printf("Default sanitizer created: %v\n", s != nil)
	
	// Create a sanitizer with custom XSS settings
	s2 := New(WithXSSAllowedTags("p", "b", "a"))
	fmt.Printf("Custom sanitizer created: %v\n", s2 != nil)
	
	// Output:
	// Default sanitizer created: true
	// Custom sanitizer created: true
}

// ExampleSanitizer_Process demonstrates basic usage of the Process method.
func ExampleSanitizer_Process() {
	s := New()
	input := "  <b>Test!</b>  "
	
	// Apply multiple rules
	result := s.Process(input, Trim, StripTags, MinLength(3))
	
	if result.IsValid {
		fmt.Printf("Sanitized: %s\n", result.SanitizedValue)
	} else {
		fmt.Printf("Errors: %v\n", result.Errors)
	}
	
	// Output:
	// Sanitized: Test!
}

// ExampleSanitizer_Process_validation demonstrates validation rules.
func ExampleSanitizer_Process_validation() {
	s := New()
	
	// Test with valid email
	result1 := s.Process("user@example.com", IsEmail, Required)
	fmt.Printf("Valid email: %v\n", result1.IsValid)
	
	// Test with invalid email
	result2 := s.Process("invalid-email", IsEmail, Required)
	fmt.Printf("Invalid email: %v\n", result2.IsValid)
	if !result2.IsValid {
		fmt.Printf("Error: %s\n", result2.Errors[0])
	}
	
	// Output:
	// Valid email: true
	// Invalid email: false
	// Error: invalid email format
}

// ExampleTrim demonstrates the Trim rule.
func ExampleTrim() {
	input := "  hello world  "
	result, _ := Trim(input)
	fmt.Printf("Trimmed: '%s'\n", result)
	
	// Output:
	// Trimmed: 'hello world'
}

// ExampleStripTags demonstrates the StripTags rule.
func ExampleStripTags() {
	input := "<p>Hello <b>world</b>!</p>"
	result, _ := StripTags(input)
	fmt.Printf("Stripped: %s\n", result)
	
	// Output:
	// Stripped: Hello world!
}

// ExampleMinLength demonstrates the MinLength validation rule.
func ExampleMinLength() {
	rule := MinLength(5)
	
	// Valid input
	result1, err1 := rule("hello")
	fmt.Printf("Valid (5 chars): %v, error: %v\n", result1, err1)
	
	// Invalid input
	result2, err2 := rule("hi")
	fmt.Printf("Invalid (2 chars): %v, error: %v\n", result2, err2)
	
	// Output:
	// Valid (5 chars): hello, error: <nil>
	// Invalid (2 chars): hi, error: length must be at least 5 characters
}

// ExampleMaxLength demonstrates the MaxLength validation rule.
func ExampleMaxLength() {
	rule := MaxLength(10)
	
	// Valid input
	result1, err1 := rule("hello")
	fmt.Printf("Valid (5 chars): %v, error: %v\n", result1, err1)
	
	// Invalid input
	result2, err2 := rule("this is too long")
	fmt.Printf("Invalid (16 chars): %v, error: %v\n", result2, err2)
	
	// Output:
	// Valid (5 chars): hello, error: <nil>
	// Invalid (16 chars): this is too long, error: length must not exceed 10 characters
}

// ExampleIsEmail demonstrates the IsEmail validation rule.
func ExampleIsEmail() {
	// Valid email
	result1, err1 := IsEmail("user@example.com")
	fmt.Printf("Valid email: %v, error: %v\n", result1, err1)
	
	// Invalid email
	result2, err2 := IsEmail("invalid-email")
	fmt.Printf("Invalid email: %v, error: %v\n", result2, err2)
	
	// Output:
	// Valid email: user@example.com, error: <nil>
	// Invalid email: invalid-email, error: invalid email format
}

// ExampleCapitalizeFirst demonstrates the CapitalizeFirst rule.
func ExampleCapitalizeFirst() {
	input := "hello world"
	result, _ := CapitalizeFirst(input)
	fmt.Printf("Capitalized: %s\n", result)
	
	// Output:
	// Capitalized: Hello world
}

// ExampleCapitalizeWords demonstrates the CapitalizeWords rule.
func ExampleCapitalizeWords() {
	input := "hello world"
	result, _ := CapitalizeWords(input)
	fmt.Printf("Capitalized words: %s\n", result)
	
	// Output:
	// Capitalized words: Hello World
}

// ExampleTruncate demonstrates the Truncate rule.
func ExampleTruncate() {
	rule := Truncate(10)
	input := "This is a very long string that should be truncated"
	result, _ := rule(input)
	fmt.Printf("Truncated: %s\n", result)
	
	// Output:
	// Truncated: This is...
}

// ExampleRemoveSubstring demonstrates the RemoveSubstring rule.
func ExampleRemoveSubstring() {
	rule := RemoveSubstring("world")
	input := "hello world"
	result, _ := rule(input)
	fmt.Printf("Removed 'world': %s\n", result)
	
	// Output:
	// Removed 'world': hello 
}

// ExampleReplaceSubstring demonstrates the ReplaceSubstring rule.
func ExampleReplaceSubstring() {
	rule := ReplaceSubstring("world", "universe")
	input := "hello world"
	result, _ := rule(input)
	fmt.Printf("Replaced 'world' with 'universe': %s\n", result)
	
	// Output:
	// Replaced 'world' with 'universe': hello universe
}

// ExampleResult demonstrates the Result struct methods.
func ExampleResult() {
	s := New()
	result := s.Process("  <script>alert('xss')</script><b>Hello</b>  ", Trim, StripTags, MinLength(3))
	
	fmt.Printf("Sanitized: %s\n", result.SanitizedValue)
	fmt.Printf("Valid: %v\n", result.IsValid)
	fmt.Printf("Has errors: %v\n", result.HasErrors())
	
	if result.HasErrors() {
		fmt.Printf("Error messages: %v\n", result.ErrorMessages())
	}
	
	// Output:
	// Sanitized: Hello
	// Valid: true
	// Has errors: false
}
