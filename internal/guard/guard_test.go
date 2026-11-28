package guard

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/policy"
)

var at = time.Date(2026, 3, 4, 10, 30, 0, 0, time.UTC)

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(`{"domains":["example.com"],"allowed_verbs":["scan"]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDecide(t *testing.T) {
	cases := []struct {
		name    string
		plan    Plan
		allow   bool
		wantErr bool
	}{
		{name: "allowed", plan: Plan{Target: "example.com", Verb: "scan"}, allow: true},
		{name: "verb denied", plan: Plan{Target: "example.com", Verb: "deploy"}, allow: false},
		{name: "target denied", plan: Plan{Target: "example.net", Verb: "scan"}, allow: false},
		{name: "bad target", plan: Plan{Target: "http://bad host", Verb: "scan"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, tg, err := Decide(testPolicy(t), tc.plan, at)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Decide() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if d.Allowed != tc.allow || tg.Host == "" {
				t.Fatalf("decision = %+v, target = %+v", d, tg)
			}
		})
	}
}

func TestCommandLine(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{name: "empty", in: nil, want: ""},
		{name: "simple", in: []string{"probe", "example.com"}, want: "probe example.com"},
		{name: "with space", in: []string{"probe", "a b"}, want: "probe 'a b'"},
		{name: "empty arg", in: []string{"probe", ""}, want: "probe ''"},
		{name: "quote inside", in: []string{"probe", "it's"}, want: "probe 'it'\\''s'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CommandLine(tc.in); got != tc.want {
				t.Fatalf("CommandLine() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestExecuteDryRunNeverRuns(t *testing.T) {
	cases := []struct {
		name     string
		plan     Plan
		wantCode int
		wantOut  string
	}{
		{
			name:     "allowed dry run",
			plan:     Plan{Target: "example.com", Verb: "scan", Command: []string{"tool", "example.com"}},
			wantCode: 0,
			wantOut:  "would run: tool example.com",
		},
		{
			name:     "denied dry run",
			plan:     Plan{Target: "example.net", Verb: "scan", Command: []string{"tool"}},
			wantCode: 1,
		},
		{
			name:     "bad target",
			plan:     Plan{Target: "http://bad host", Verb: "scan", Command: []string{"tool"}},
			wantCode: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Execute(testPolicy(t), tc.plan, at, true, &out, &errOut)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, out.String(), errOut.String())
			}
			if tc.wantOut != "" && !strings.Contains(out.String(), tc.wantOut) {
				t.Fatalf("stdout = %q", out.String())
			}
			if strings.Contains(out.String(), "ran:") {
				t.Fatal("dry run executed a command")
			}
		})
	}
}
