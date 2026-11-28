package policy

import (
	"testing"
	"time"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/target"
)

var evalAt = time.Date(2026, 3, 4, 10, 30, 0, 0, time.UTC)

func mustPolicy(t *testing.T, raw string) *Policy {
	t.Helper()
	p, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	return p
}

func mustTarget(t *testing.T, raw string) target.Target {
	t.Helper()
	tg, err := target.Parse(raw)
	if err != nil {
		t.Fatalf("target.Parse() error = %v", err)
	}
	return tg
}

func TestParseValid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty object", raw: `{}`},
		{name: "domains", raw: `{"domains":["example.com","*.example.net"]}`},
		{name: "ranges", raw: `{"cidrs":["192.0.2.0/24","198.51.100.10"]}`},
		{name: "full document", raw: `{"domains":["example.com"],"cidrs":["203.0.113.0/24"],"exclusions":["bad.example.com","192.0.2.10"],"allowed_verbs":["scan"],"windows":[{"start":"09:00","end":"17:00"}],"required_labels":["engagement-42"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPolicy(t, tc.raw)
			if p == nil {
				t.Fatal("nil policy")
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "bad json", raw: `{`},
		{name: "bad cidr", raw: `{"cidrs":["192.0.2.0/99"]}`},
		{name: "bad domain wildcard", raw: `{"domains":["a*.example.com"]}`},
		{name: "bare wildcard", raw: `{"domains":["*"]}`},
		{name: "bad window", raw: `{"windows":[{"start":"25:00","end":"26:00"}]}`},
		{name: "empty verb", raw: `{"allowed_verbs":[" "]}`},
		{name: "empty label", raw: `{"required_labels":[""]}`},
		{name: "bad exclusion", raw: `{"exclusions":["not an address"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil {
				t.Fatalf("Parse(%q) unexpectedly succeeded", tc.raw)
			}
		})
	}
}

func TestEvaluateDomains(t *testing.T) {
	p := mustPolicy(t, `{"domains":["example.com","*.example.net","host.example.org"]}`)
	cases := []struct {
		name   string
		target string
		allow  bool
		rule   string
	}{
		{name: "apex", target: "example.com", allow: true, rule: "domain:example.com"},
		{name: "subdomain", target: "www.example.com", allow: true, rule: "domain:example.com"},
		{name: "wildcard child", target: "a.example.net", allow: true, rule: "domain:*.example.net"},
		{name: "wildcard skips apex", target: "example.net", allow: false},
		{name: "exact host", target: "host.example.org", allow: true, rule: "domain:host.example.org"},
		{name: "sibling not allowed", target: "other.example.org", allow: false},
		{name: "suffix trick", target: "notexample.com", allow: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(mustTarget(t, tc.target), "", nil, evalAt)
			if d.Allowed != tc.allow {
				t.Fatalf("decision = %+v, want allow %v", d, tc.allow)
			}
			if tc.allow && d.Rule != tc.rule {
				t.Fatalf("rule = %q, want %q", d.Rule, tc.rule)
			}
		})
	}
}

func TestEvaluateRanges(t *testing.T) {
	p := mustPolicy(t, `{"cidrs":["192.0.2.0/24","198.51.100.10"]}`)
	cases := []struct {
		name   string
		target string
		allow  bool
	}{
		{name: "inside first range", target: "192.0.2.10", allow: true},
		{name: "outside first range", target: "203.0.113.20", allow: false},
		{name: "single address", target: "198.51.100.10", allow: true},
		{name: "neighbor address", target: "198.51.100.11", allow: false},
		{name: "second documentation range", target: "203.0.113.10", allow: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(mustTarget(t, tc.target), "", nil, evalAt)
			if d.Allowed != tc.allow {
				t.Fatalf("decision = %+v, want allow %v", d, tc.allow)
			}
		})
	}
}

func TestEvaluateExclusions(t *testing.T) {
	p := mustPolicy(t, `{"domains":["example.com"],"cidrs":["192.0.2.0/24"],"exclusions":["bad.example.com","192.0.2.10","198.51.100.0/24"]}`)
	cases := []struct {
		name   string
		target string
		allow  bool
		reason string
	}{
		{name: "excluded domain", target: "bad.example.com", allow: false, reason: "excluded by domain bad.example.com"},
		{name: "excluded child", target: "a.bad.example.com", allow: false},
		{name: "allowed sibling", target: "good.example.com", allow: true},
		{name: "excluded address", target: "192.0.2.10", allow: false, reason: "excluded by address"},
		{name: "allowed neighbor", target: "192.0.2.11", allow: true},
		{name: "excluded range", target: "198.51.100.20", allow: false, reason: "excluded by range"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(mustTarget(t, tc.target), "", nil, evalAt)
			if d.Allowed != tc.allow {
				t.Fatalf("decision = %+v, want allow %v", d, tc.allow)
			}
			if tc.reason != "" && d.Reason != tc.reason {
				t.Fatalf("reason = %q, want %q", d.Reason, tc.reason)
			}
		})
	}
}

func TestEvaluateLabels(t *testing.T) {
	p := mustPolicy(t, `{"domains":["example.com"],"required_labels":["engagement-42","approved"]}`)
	cases := []struct {
		name   string
		labels []string
		allow  bool
	}{
		{name: "both labels", labels: []string{"engagement-42", "approved"}, allow: true},
		{name: "one label", labels: []string{"approved"}, allow: false},
		{name: "no labels", labels: nil, allow: false},
		{name: "extra labels", labels: []string{"approved", "engagement-42", "extra"}, allow: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(mustTarget(t, "example.com"), "", tc.labels, evalAt)
			if d.Allowed != tc.allow {
				t.Fatalf("decision = %+v, want allow %v", d, tc.allow)
			}
		})
	}
}

func TestEvaluateWindows(t *testing.T) {
	day := mustPolicy(t, `{"domains":["example.com"],"windows":[{"start":"09:00","end":"17:00"}]}`)
	night := mustPolicy(t, `{"domains":["example.com"],"windows":[{"start":"22:00","end":"06:00"}]}`)
	cases := []struct {
		name  string
		p     *Policy
		at    time.Time
		allow bool
	}{
		{name: "inside day window", p: day, at: evalAt, allow: true},
		{name: "outside day window", p: day, at: time.Date(2026, 3, 4, 18, 0, 0, 0, time.UTC), allow: false},
		{name: "inside overnight window", p: night, at: time.Date(2026, 3, 4, 23, 0, 0, 0, time.UTC), allow: true},
		{name: "before overnight end", p: night, at: time.Date(2026, 3, 4, 5, 0, 0, 0, time.UTC), allow: true},
		{name: "outside overnight window", p: night, at: evalAt, allow: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := tc.p.Evaluate(mustTarget(t, "example.com"), "", nil, tc.at)
			if d.Allowed != tc.allow {
				t.Fatalf("decision = %+v, want allow %v", d, tc.allow)
			}
		})
	}
}

func TestEvaluateVerbs(t *testing.T) {
	p := mustPolicy(t, `{"domains":["example.com"],"allowed_verbs":["scan","review"]}`)
	cases := []struct {
		name  string
		verb  string
		allow bool
	}{
		{name: "allowed verb", verb: "scan", allow: true},
		{name: "case insensitive", verb: "REVIEW", allow: true},
		{name: "denied verb", verb: "deploy", allow: false},
		{name: "no verb", verb: "", allow: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.Evaluate(mustTarget(t, "example.com"), tc.verb, nil, evalAt)
			if d.Allowed != tc.allow {
				t.Fatalf("decision = %+v, want allow %v", d, tc.allow)
			}
		})
	}
}

func TestValidateIdempotent(t *testing.T) {
	p := mustPolicy(t, `{"domains":["example.com"],"cidrs":["192.0.2.0/24"]}`)
	cases := []struct {
		name string
		runs int
	}{
		{name: "twice", runs: 2},
		{name: "four times", runs: 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < tc.runs; i++ {
				if err := p.Validate(); err != nil {
					t.Fatalf("Validate run %d: %v", i, err)
				}
			}
			if len(p.domains) != 1 || len(p.nets) != 1 {
				t.Fatalf("compiled tables grew: domains=%d nets=%d", len(p.domains), len(p.nets))
			}
		})
	}
}
