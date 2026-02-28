package detection

import (
	"regexp"
)

// PIIMatch represents a detected PII occurrence in text.
type PIIMatch struct {
	Type     string // "ssn", "credit_card", "email", "phone", "ip_address"
	Value    string // the matched value
	Position int    // byte offset in text
	Length   int    // length of the matched value in bytes
}

// Precompiled PII regex patterns.
var (
	piiSSN   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	piiCC    = regexp.MustCompile(`\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b`)
	piiEmail = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	piiPhone = regexp.MustCompile(`\b\d{3}[-.]?\d{3}[-.]?\d{4}\b`)
	piiIP    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// piiDef pairs a regex with its type label.
type piiDef struct {
	re      *regexp.Regexp
	piiType string
}

// piiDefs is the ordered list of PII detectors. Credit card is checked before
// phone to avoid partial matches.
var piiDefs = []piiDef{
	{piiSSN, "ssn"},
	{piiCC, "credit_card"},
	{piiEmail, "email"},
	{piiPhone, "phone"},
	{piiIP, "ip_address"},
}

// DetectPII scans text for PII patterns and returns all matches found.
// Matches are returned in the order they appear in the text.
func DetectPII(text string) []PIIMatch {
	type rawMatch struct {
		piiType  string
		position int
		length   int
		value    string
	}

	var raw []rawMatch

	for _, def := range piiDefs {
		locs := def.re.FindAllStringIndex(text, -1)
		for _, loc := range locs {
			raw = append(raw, rawMatch{
				piiType:  def.piiType,
				position: loc[0],
				length:   loc[1] - loc[0],
				value:    text[loc[0]:loc[1]],
			})
		}
	}

	// Remove phone matches that are substrings of credit card matches.
	ccSet := make(map[[2]int]bool)
	for _, r := range raw {
		if r.piiType == "credit_card" {
			ccSet[[2]int{r.position, r.position + r.length}] = true
		}
	}

	var filtered []rawMatch
	for _, r := range raw {
		if r.piiType == "phone" {
			overlap := false
			for cc := range ccSet {
				if r.position >= cc[0] && r.position+r.length <= cc[1] {
					overlap = true
					break
				}
			}
			if overlap {
				continue
			}
		}
		filtered = append(filtered, r)
	}

	// Sort by position for stable output.
	// Simple insertion sort since match counts are typically small.
	for i := 1; i < len(filtered); i++ {
		for j := i; j > 0 && filtered[j].position < filtered[j-1].position; j-- {
			filtered[j], filtered[j-1] = filtered[j-1], filtered[j]
		}
	}

	matches := make([]PIIMatch, len(filtered))
	for i, r := range filtered {
		matches[i] = PIIMatch{
			Type:     r.piiType,
			Value:    r.value,
			Position: r.position,
			Length:   r.length,
		}
	}
	return matches
}
