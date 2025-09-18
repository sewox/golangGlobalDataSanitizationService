package sanitizer

import (
	"testing"
)

func TestTrim(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"spaces", "  hello  ", "hello"},
		{"tabs", "\thello\t", "hello"},
		{"newlines", "\nhello\n", "hello"},
		{"mixed", " \t\n hello \t\n ", "hello"},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := Trim(tt.input)
			if err != nil {
				t.Errorf("Trim() error = %v", err)
			}
			if result != tt.expected {
				t.Errorf("Trim() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestToLower(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"lowercase", "hello", "hello"},
		{"uppercase", "HELLO", "hello"},
		{"mixed", "HeLLo", "hello"},
		{"unicode", "HELLO 世界", "hello 世界"},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ToLower(tt.input)
			if err != nil {
				t.Errorf("ToLower() error = %v", err)
			}
			if result != tt.expected {
				t.Errorf("ToLower() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestStripTags(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"no tags", "hello world", "hello world"},
		{"simple tag", "<b>hello</b>", "hello"},
		{"multiple tags", "<p>hello <b>world</b></p>", "hello world"},
		{"self closing", "hello<br/>world", "helloworld"},
		{"nested", "<div><p>hello</p></div>", "hello"},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := StripTags(tt.input)
			if err != nil {
				t.Errorf("StripTags() error = %v", err)
			}
			if result != tt.expected {
				t.Errorf("StripTags() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestMinLength(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		minLength   int
		shouldError bool
	}{
		{"valid", "hello", 3, false},
		{"exact", "hi", 2, false},
		{"too short", "hi", 3, true},
		{"empty", "", 1, true},
		{"unicode", "世界", 1, false},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := MinLength(tt.minLength)
			_, err := rule(tt.input)
			
			if tt.shouldError && err == nil {
				t.Errorf("MinLength(%d) should have errored for input %q", tt.minLength, tt.input)
			}
			if !tt.shouldError && err != nil {
				t.Errorf("MinLength(%d) should not have errored for input %q: %v", tt.minLength, tt.input, err)
			}
		})
	}
}

func TestMaxLength(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		maxLength   int
		shouldError bool
	}{
		{"valid", "hello", 10, false},
		{"exact", "hi", 2, false},
		{"too long", "hello", 3, true},
		{"empty", "", 1, false},
		{"unicode", "世界", 1, true},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := MaxLength(tt.maxLength)
			_, err := rule(tt.input)
			
			if tt.shouldError && err == nil {
				t.Errorf("MaxLength(%d) should have errored for input %q", tt.maxLength, tt.input)
			}
			if !tt.shouldError && err != nil {
				t.Errorf("MaxLength(%d) should not have errored for input %q: %v", tt.maxLength, tt.input, err)
			}
		})
	}
}

func TestIsEmail(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		shouldError bool
	}{
		{"valid", "test@example.com", false},
		{"valid with subdomain", "user@mail.example.com", false},
		{"invalid no @", "testexample.com", true},
		{"invalid no domain", "test@", true},
		{"invalid no local", "@example.com", true},
		{"empty", "", true},
		{"invalid format", "not an email", true},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := IsEmail(tt.input)
			
			if tt.shouldError && err == nil {
				t.Errorf("IsEmail() should have errored for input %q", tt.input)
			}
			if !tt.shouldError && err != nil {
				t.Errorf("IsEmail() should not have errored for input %q: %v", tt.input, err)
			}
		})
	}
}

func TestIsNumeric(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		shouldError bool
	}{
		{"valid", "123", false},
		{"valid zero", "0", false},
		{"invalid with letters", "123a", true},
		{"invalid with spaces", "123 456", true},
		{"empty", "", true},
		{"invalid with dots", "123.45", true},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := IsNumeric(tt.input)
			
			if tt.shouldError && err == nil {
				t.Errorf("IsNumeric() should have errored for input %q", tt.input)
			}
			if !tt.shouldError && err != nil {
				t.Errorf("IsNumeric() should not have errored for input %q: %v", tt.input, err)
			}
		})
	}
}

func TestRequired(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		shouldError bool
	}{
		{"valid", "hello", false},
		{"valid with spaces", " hello ", false},
		{"invalid empty", "", true},
		{"invalid only spaces", "   ", true},
		{"invalid only tabs", "\t\t", true},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Required(tt.input)
			
			if tt.shouldError && err == nil {
				t.Errorf("Required() should have errored for input %q", tt.input)
			}
			if !tt.shouldError && err != nil {
				t.Errorf("Required() should not have errored for input %q: %v", tt.input, err)
			}
		})
	}
}

func TestRemoveExtraSpaces(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"single space", "hello world", "hello world"},
		{"multiple spaces", "hello    world", "hello world"},
		{"tabs and spaces", "hello\t\tworld", "hello world"},
		{"newlines", "hello\n\nworld", "hello world"},
		{"mixed whitespace", "hello \t\n world", "hello world"},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := RemoveExtraSpaces(tt.input)
			if err != nil {
				t.Errorf("RemoveExtraSpaces() error = %v", err)
			}
			if result != tt.expected {
				t.Errorf("RemoveExtraSpaces() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestCapitalizeFirst(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"single char", "a", "A"},
		{"already capitalized", "Hello", "Hello"},
		{"lowercase", "hello", "Hello"},
		{"mixed case", "hELLO", "HELLO"},
		{"with spaces", "hello world", "Hello world"},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := CapitalizeFirst(tt.input)
			if err != nil {
				t.Errorf("CapitalizeFirst() error = %v", err)
			}
			if result != tt.expected {
				t.Errorf("CapitalizeFirst() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		maxLen   int
		expected string
	}{
		{"empty", "", 5, ""},
		{"short enough", "hello", 10, "hello"},
		{"exact length", "hello", 5, "hello"},
		{"too long", "hello world", 5, "he..."},
		{"very short max", "hello", 2, "he"},
		{"unicode", "世界", 1, "世"},
	}
	
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := Truncate(tt.maxLen)
			result, err := rule(tt.input)
			if err != nil {
				t.Errorf("Truncate(%d) error = %v", tt.maxLen, err)
			}
			if result != tt.expected {
				t.Errorf("Truncate(%d) = %v, want %v", tt.maxLen, result, tt.expected)
			}
		})
	}
}
