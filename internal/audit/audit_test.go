package audit

import (
	"os"
	"path/filepath"
	"testing"
)

const testKey = "0123456789abcdef0123456789abcdef"

func TestMakeRecord(t *testing.T) {
	e := Entry{Time: "2026-03-04T10:30:00Z", Target: "example.com", Verb: "scan", Allowed: true, Reason: "allowed", Rule: "domain:example.com"}
	cases := []struct {
		name     string
		entry    Entry
		wantTime string
	}{
		{name: "explicit time", entry: e, wantTime: e.Time},
		{name: "filled time", entry: Entry{Target: "example.net"}, wantTime: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := MakeRecord([]byte(testKey), tc.entry)
			if len(r.Signature) != 64 {
				t.Fatalf("signature length = %d", len(r.Signature))
			}
			if tc.wantTime != "" && r.Entry.Time != tc.wantTime {
				t.Fatalf("time = %q", r.Entry.Time)
			}
			if tc.wantTime == "" && r.Entry.Time == "" {
				t.Fatal("time was not filled")
			}
		})
	}
}

func TestSignIsDeterministic(t *testing.T) {
	e := Entry{Time: "2026-03-04T10:30:00Z", Target: "example.com", Allowed: true, Reason: "allowed"}
	cases := []struct {
		name string
		key  string
		same bool
	}{
		{name: "same key", key: testKey, same: true},
		{name: "different key", key: "abcdef0123456789abcdef0123456789", same: false},
	}
	want := sign([]byte(testKey), e)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sign([]byte(tc.key), e)
			if (got == want) != tc.same {
				t.Fatalf("signature comparison = %v, want %v", got == want, tc.same)
			}
		})
	}
}

func TestAppendAndRead(t *testing.T) {
	cases := []struct {
		name   string
		count  int
		key    string
		wantOk int
	}{
		{name: "one record", count: 1, key: testKey, wantOk: 1},
		{name: "three records", count: 3, key: testKey, wantOk: 3},
		{name: "wrong key", count: 2, key: "ffffff0123456789abcdef0123456789", wantOk: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "decisions.jsonl")
			for i := 0; i < tc.count; i++ {
				err := Append(path, []byte(testKey), Entry{Target: "example.com", Verb: "scan", Allowed: true, Reason: "allowed"})
				if err != nil {
					t.Fatal(err)
				}
			}
			records, err := Read(path, []byte(tc.key))
			if err != nil {
				t.Fatal(err)
			}
			valid := 0
			for _, r := range records {
				if r.Valid {
					valid++
				}
			}
			if valid != tc.wantOk {
				t.Fatalf("valid = %d, want %d", valid, tc.wantOk)
			}
		})
	}
}

func TestReadMalformed(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantLen int
		wantErr bool
	}{
		{name: "missing file", content: "", wantLen: 0},
		{name: "blank lines", content: "\n\n", wantLen: 0},
		{name: "bad json", content: "not json\n", wantLen: 1},
		{name: "tampered signature", content: `{"entry":{"time":"2026-03-04T10:30:00Z","target":"example.com","allowed":true,"reason":"allowed"},"signature":"deadbeef"}`, wantLen: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "decisions.jsonl")
			if tc.content != "" {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			records, err := Read(path, []byte(testKey))
			if (err != nil) != tc.wantErr {
				t.Fatalf("Read() error = %v", err)
			}
			if len(records) != tc.wantLen {
				t.Fatalf("records = %d, want %d", len(records), tc.wantLen)
			}
		})
	}
}

func TestLoadKey(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantErr bool
	}{
		{name: "valid", content: testKey + "\n"},
		{name: "too short", content: "short", wantErr: true},
		{name: "whitespace only", content: "   ", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key.txt")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			key, err := LoadKey(path)
			if (err != nil) != tc.wantErr {
				t.Fatalf("LoadKey() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && len(key) < 16 {
				t.Fatalf("key length = %d", len(key))
			}
		})
	}
}

func TestNewKey(t *testing.T) {
	cases := []struct {
		name string
		runs int
	}{
		{name: "single", runs: 1},
		{name: "three distinct", runs: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			for i := 0; i < tc.runs; i++ {
				key, err := NewKey()
				if err != nil {
					t.Fatal(err)
				}
				if len(key) != 64 || seen[key] {
					t.Fatalf("unexpected key: length=%d duplicate=%v", len(key), seen[key])
				}
				seen[key] = true
			}
		})
	}
}
