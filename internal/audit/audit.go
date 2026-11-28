// Package audit writes and verifies HMAC-signed JSONL decisions.
package audit

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Entry is one recorded decision.
type Entry struct {
	Time    string   `json:"time"`
	Target  string   `json:"target"`
	Verb    string   `json:"verb"`
	Allowed bool     `json:"allowed"`
	Reason  string   `json:"reason"`
	Rule    string   `json:"rule"`
	Labels  []string `json:"labels,omitempty"`
}

// Record wraps an entry with its signature.
type Record struct {
	Entry     Entry  `json:"entry"`
	Signature string `json:"signature"`
}

// VerifiedRecord adds the verification result to a parsed record.
type VerifiedRecord struct {
	Record  Record
	Valid   bool
	Message string
}

// NewKey returns a random 32-byte key encoded as hex.
func NewKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate key: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// LoadKey reads a key file and checks its length.
func LoadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}
	key := []byte(strings.TrimSpace(string(b)))
	if len(key) < 16 {
		return nil, errors.New("key must contain at least 16 characters")
	}
	return key, nil
}

func canonical(e Entry) []byte {
	b, err := json.Marshal(e)
	if err != nil {
		return nil
	}
	return b
}

func sign(key []byte, e Entry) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(canonical(e))
	return hex.EncodeToString(mac.Sum(nil))
}

// MakeRecord signs an entry with the supplied key.
func MakeRecord(key []byte, e Entry) Record {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339)
	}
	return Record{Entry: e, Signature: sign(key, e)}
}

// Append signs and appends one entry as a single JSONL line.
func Append(path string, key []byte, e Entry) error {
	record := MakeRecord(key, e)
	b, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode record: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("append %s: %w", path, err)
	}
	return nil
}

// Read parses and verifies every record in a JSONL file. Missing files yield
// an empty list. Malformed lines are reported without aborting the whole file.
func Read(path string, key []byte) ([]VerifiedRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	var out []VerifiedRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var record Record
		if err := json.Unmarshal([]byte(text), &record); err != nil {
			out = append(out, VerifiedRecord{Message: fmt.Sprintf("line %d: malformed", line)})
			continue
		}
		expected := sign(key, record.Entry)
		out = append(out, VerifiedRecord{
			Record:  record,
			Valid:   hmac.Equal([]byte(expected), []byte(record.Signature)),
			Message: fmt.Sprintf("line %d", line),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return out, nil
}
