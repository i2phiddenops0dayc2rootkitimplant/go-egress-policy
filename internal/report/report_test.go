package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/audit"
)

func sampleRecords() []audit.VerifiedRecord {
	validAllow := audit.MakeRecord([]byte("0123456789abcdef0123456789abcdef"), audit.Entry{Target: "example.com", Allowed: true})
	validDeny := audit.MakeRecord([]byte("0123456789abcdef0123456789abcdef"), audit.Entry{Target: "example.net", Allowed: false})
	return []audit.VerifiedRecord{
		{Record: validAllow, Valid: true},
		{Record: validDeny, Valid: true},
		{Record: validAllow, Valid: false},
		{Record: audit.Record{}, Message: "line 4: malformed"},
	}
}

func TestSummarize(t *testing.T) {
	cases := []struct {
		name  string
		input []audit.VerifiedRecord
		want  Summary
	}{
		{name: "empty", input: nil, want: Summary{}},
		{name: "mixed", input: sampleRecords(), want: Summary{Total: 4, Valid: 2, Invalid: 1, Malformed: 1, Allowed: 1, Denied: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Summarize(tc.input)
			if got != tc.want {
				t.Fatalf("Summarize() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestJSON(t *testing.T) {
	cases := []struct {
		name  string
		input Summary
	}{
		{name: "empty", input: Summary{}},
		{name: "populated", input: Summarize(sampleRecords())},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := JSON(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			var got Summary
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if got != tc.input {
				t.Fatalf("decoded = %+v, want %+v", got, tc.input)
			}
		})
	}
}

func TestMarkdown(t *testing.T) {
	cases := []struct {
		name     string
		input    Summary
		contains []string
	}{
		{name: "empty", input: Summary{}, contains: []string{"# Audit report", "| Total records | 0 |"}},
		{name: "populated", input: Summarize(sampleRecords()), contains: []string{"| Valid signatures | 2 |", "| Invalid signatures | 1 |", "| Malformed lines | 1 |"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := string(Markdown(tc.input))
			for _, want := range tc.contains {
				if !strings.Contains(out, want) {
					t.Fatalf("markdown missing %q:\n%s", want, out)
				}
			}
		})
	}
}
