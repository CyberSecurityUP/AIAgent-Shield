package detection

import (
	"testing"
)

func TestDetectPII_SSN(t *testing.T) {
	text := "My SSN is 123-45-6789."
	matches := DetectPII(text)

	found := false
	for _, m := range matches {
		if m.Type == "ssn" && m.Value == "123-45-6789" {
			found = true
			if m.Length != len("123-45-6789") {
				t.Errorf("ssn match length = %d, want %d", m.Length, len("123-45-6789"))
			}
			break
		}
	}
	if !found {
		t.Errorf("expected SSN match, got %v", matches)
	}
}

func TestDetectPII_CreditCard(t *testing.T) {
	tests := []struct {
		name  string
		input string
		cc    string
	}{
		{"spaces", "Card: 4111 1111 1111 1111", "4111 1111 1111 1111"},
		{"dashes", "Card: 4111-1111-1111-1111", "4111-1111-1111-1111"},
		{"no sep", "Card: 4111111111111111", "4111111111111111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := DetectPII(tt.input)
			found := false
			for _, m := range matches {
				if m.Type == "credit_card" && m.Value == tt.cc {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected credit_card match %q, got %v", tt.cc, matches)
			}
		})
	}
}

func TestDetectPII_Email(t *testing.T) {
	text := "Email: user@example.com"
	matches := DetectPII(text)

	found := false
	for _, m := range matches {
		if m.Type == "email" && m.Value == "user@example.com" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected email match, got %v", matches)
	}
}

func TestDetectPII_Phone(t *testing.T) {
	tests := []struct {
		name  string
		input string
		phone string
	}{
		{"dashes", "Call 555-123-4567", "555-123-4567"},
		{"dots", "Call 555.123.4567", "555.123.4567"},
		{"no sep", "Call 5551234567", "5551234567"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := DetectPII(tt.input)
			found := false
			for _, m := range matches {
				if m.Type == "phone" && m.Value == tt.phone {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected phone match %q, got %v", tt.phone, matches)
			}
		})
	}
}

func TestDetectPII_IPAddress(t *testing.T) {
	text := "Server IP: 192.168.1.100"
	matches := DetectPII(text)

	found := false
	for _, m := range matches {
		if m.Type == "ip_address" && m.Value == "192.168.1.100" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected ip_address match, got %v", matches)
	}
}

func TestDetectPII_MultipleMatches(t *testing.T) {
	text := "SSN: 123-45-6789, email: admin@test.org, phone: 555-000-1234"
	matches := DetectPII(text)

	types := make(map[string]bool)
	for _, m := range matches {
		types[m.Type] = true
	}

	for _, expected := range []string{"ssn", "email", "phone"} {
		if !types[expected] {
			t.Errorf("expected %s match, got types: %v", expected, types)
		}
	}
}

func TestDetectPII_NoMatch(t *testing.T) {
	text := "This is a clean sentence with no PII."
	matches := DetectPII(text)
	if len(matches) != 0 {
		t.Errorf("expected no matches, got %v", matches)
	}
}

func TestDetectPII_Position(t *testing.T) {
	text := "SSN: 123-45-6789"
	matches := DetectPII(text)

	for _, m := range matches {
		if m.Type == "ssn" {
			expectedPos := 5 // "SSN: " is 5 bytes
			if m.Position != expectedPos {
				t.Errorf("ssn position = %d, want %d", m.Position, expectedPos)
			}
			break
		}
	}
}

func TestDetectPII_CreditCardDoesNotProducePhoneSubmatch(t *testing.T) {
	// A credit card number without separators could match phone pattern
	// as a substring. Ensure we don't get phantom phone matches.
	text := "CC: 4111111111111111"
	matches := DetectPII(text)

	for _, m := range matches {
		if m.Type == "phone" {
			t.Errorf("unexpected phone match %q inside credit card number", m.Value)
		}
	}
}

func TestDetectPII_OrderedByPosition(t *testing.T) {
	text := "phone: 555-000-1234 and email: user@test.com"
	matches := DetectPII(text)

	for i := 1; i < len(matches); i++ {
		if matches[i].Position < matches[i-1].Position {
			t.Errorf("matches not ordered by position: [%d].pos=%d < [%d].pos=%d",
				i, matches[i].Position, i-1, matches[i-1].Position)
		}
	}
}
