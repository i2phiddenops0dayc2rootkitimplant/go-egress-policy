// Package report summarizes verified audit records.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/audit"
)

// Summary counts signature and decision outcomes in a log.
type Summary struct {
	Total     int `json:"total"`
	Valid     int `json:"valid"`
	Invalid   int `json:"invalid"`
	Malformed int `json:"malformed"`
	Allowed   int `json:"allowed"`
	Denied    int `json:"denied"`
}

// Summarize classifies every parsed record.
func Summarize(records []audit.VerifiedRecord) Summary {
	var s Summary
	for _, r := range records {
		if r.Record.Signature == "" {
			s.Malformed++
			continue
		}
		if !r.Valid {
			s.Invalid++
			continue
		}
		s.Valid++
		if r.Record.Entry.Allowed {
			s.Allowed++
		} else {
			s.Denied++
		}
	}
	s.Total = len(records)
	return s
}

// JSON renders an indented summary.
func JSON(s Summary) ([]byte, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode summary: %w", err)
	}
	return append(b, '\n'), nil
}

// Markdown renders a compact summary table.
func Markdown(s Summary) []byte {
	var buf bytes.Buffer
	buf.WriteString("# Audit report\n\n")
	buf.WriteString("| Metric | Count |\n|---|---|\n")
	fmt.Fprintf(&buf, "| Total records | %d |\n", s.Total)
	fmt.Fprintf(&buf, "| Valid signatures | %d |\n", s.Valid)
	fmt.Fprintf(&buf, "| Invalid signatures | %d |\n", s.Invalid)
	fmt.Fprintf(&buf, "| Malformed lines | %d |\n", s.Malformed)
	fmt.Fprintf(&buf, "| Allowed decisions | %d |\n", s.Allowed)
	fmt.Fprintf(&buf, "| Denied decisions | %d |\n", s.Denied)
	return buf.Bytes()
}
