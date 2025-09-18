package sanitizer

// Option is a function that configures a Sanitizer instance.
type Option func(*Sanitizer)

// WithXSSAllowedTags configures the sanitizer to allow specific HTML tags
// in XSS filtering. By default, only basic formatting tags are allowed.
//
// Example:
//   s := sanitizer.New(sanitizer.WithXSSAllowedTags("p", "b", "a", "div"))
func WithXSSAllowedTags(tags ...string) Option {
	return func(s *Sanitizer) {
		s.mu.Lock()
		defer s.mu.Unlock()
		
		// Clear existing tags and set new ones
		s.xssAllowedTags = make(map[string]bool)
		for _, tag := range tags {
			s.xssAllowedTags[tag] = true
		}
	}
}

// WithXSSAllowedAttrs configures the sanitizer to allow specific HTML attributes
// in XSS filtering. By default, only href, title, and alt attributes are allowed.
//
// Example:
//   s := sanitizer.New(sanitizer.WithXSSAllowedAttrs("href", "title", "class", "id"))
func WithXSSAllowedAttrs(attrs ...string) Option {
	return func(s *Sanitizer) {
		s.mu.Lock()
		defer s.mu.Unlock()
		
		// Clear existing attributes and set new ones
		s.xssAllowedAttrs = make(map[string]bool)
		for _, attr := range attrs {
			s.xssAllowedAttrs[attr] = true
		}
	}
}

// WithXSSAllowedTagsAndAttrs is a convenience function that configures both
// allowed tags and attributes in a single call.
//
// Example:
//   s := sanitizer.New(sanitizer.WithXSSAllowedTagsAndAttrs(
//       []string{"p", "b", "a", "div"},
//       []string{"href", "title", "class", "id"},
//   ))
func WithXSSAllowedTagsAndAttrs(tags, attrs []string) Option {
	return func(s *Sanitizer) {
		s.mu.Lock()
		defer s.mu.Unlock()
		
		// Set allowed tags
		s.xssAllowedTags = make(map[string]bool)
		for _, tag := range tags {
			s.xssAllowedTags[tag] = true
		}
		
		// Set allowed attributes
		s.xssAllowedAttrs = make(map[string]bool)
		for _, attr := range attrs {
			s.xssAllowedAttrs[attr] = true
		}
	}
}
