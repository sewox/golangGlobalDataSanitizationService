package sanitizer

import (
	"sync"
	"testing"
)

func TestNew(t *testing.T) {
	// Test default constructor
	s := New()
	if s == nil {
		t.Fatal("New() returned nil")
	}
	
	// Test with options
	s2 := New(WithXSSAllowedTags("p", "b"))
	if s2 == nil {
		t.Fatal("New() with options returned nil")
	}
}

func TestProcess(t *testing.T) {
	s := New()
	
	tests := []struct {
		name     string
		input    string
		rules    []Rule
		expected string
		valid    bool
	}{
		{
			name:     "Trim and StripTags",
			input:    "  <b>Test!</b>  ",
			rules:    []Rule{Trim, StripTags},
			expected: "Test!",
			valid:    true,
		},
		{
			name:     "Validation failure",
			input:    "ab",
			rules:    []Rule{MinLength(3)},
			expected: "ab",
			valid:    false,
		},
		{
			name:     "Multiple rules",
			input:    "  <script>alert('xss')</script><b>Hello</b>  ",
			rules:    []Rule{Trim, StripTags, MinLength(3)},
			expected: "Hello",
			valid:    true,
		},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := s.Process(tt.input, tt.rules...)
			
			if result.SanitizedValue != tt.expected {
				t.Errorf("Process() sanitized value = %v, want %v", result.SanitizedValue, tt.expected)
			}
			
			if result.IsValid != tt.valid {
				t.Errorf("Process() IsValid = %v, want %v", result.IsValid, tt.valid)
			}
		})
	}
}

func TestProcessConcurrency(t *testing.T) {
	s := New()
	
	const numGoroutines = 100
	const numOperations = 10
	
	var wg sync.WaitGroup
	errors := make(chan error, numGoroutines*numOperations)
	
	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			
			for j := 0; j < numOperations; j++ {
				input := "  <b>Test</b>  "
				result := s.Process(input, Trim, StripTags, MinLength(3))
				
				if result.SanitizedValue != "Test" {
					errors <- &testError{id, j, "unexpected sanitized value"}
					return
				}
				
				if !result.IsValid {
					errors <- &testError{id, j, "unexpected validation failure"}
					return
				}
			}
		}(i)
	}
	
	wg.Wait()
	close(errors)
	
	// Check for errors
	for err := range errors {
		t.Error(err)
	}
}

func TestResultMethods(t *testing.T) {
	result := Result{
		SanitizedValue: "test",
		IsValid:        false,
		Errors:         []error{&testError{0, 0, "test error"}},
	}
	
	if !result.HasErrors() {
		t.Error("HasErrors() should return true")
	}
	
	messages := result.ErrorMessages()
	if len(messages) != 1 {
		t.Errorf("ErrorMessages() length = %d, want 1", len(messages))
	}
	
	errorStr := result.ErrorString()
	if errorStr == "" {
		t.Error("ErrorString() should not be empty")
	}
	
	str := result.String()
	if str == "" {
		t.Error("String() should not be empty")
	}
}

type testError struct {
	id, op int
	msg    string
}

func (e *testError) Error() string {
	return e.msg
}
