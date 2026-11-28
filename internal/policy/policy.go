// Package policy evaluates operator-supplied scope rules.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/target"
)

// Window is a UTC time-of-day range. An end earlier than the start wraps past
// midnight.
type Window struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// Policy is the on-disk scope document plus compiled lookup tables.
type Policy struct {
	Domains        []string `json:"domains,omitempty"`
	CIDRs          []string `json:"cidrs,omitempty"`
	Exclusions     []string `json:"exclusions,omitempty"`
	AllowedVerbs   []string `json:"allowed_verbs,omitempty"`
	Windows        []Window `json:"windows,omitempty"`
	RequiredLabels []string `json:"required_labels,omitempty"`

	nets    []*net.IPNet
	exNets  []*net.IPNet
	exIPs   []net.IP
	domains []string
}

// Decision is the result of one evaluation.
type Decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	Rule    string `json:"rule"`
}

// Load reads a policy file and validates it.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return Parse(b)
}

// Parse decodes and validates policy JSON.
func Parse(b []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks every rule and prepares compiled forms. It is idempotent.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("nil policy")
	}
	p.nets = nil
	p.exNets = nil
	p.exIPs = nil
	p.domains = nil

	for _, raw := range p.Domains {
		d := normalizeDomain(raw)
		if d == "" || strings.Contains(d, " ") {
			return fmt.Errorf("invalid domain rule %q", raw)
		}
		if strings.Contains(d, "*") && !strings.HasPrefix(d, "*.") {
			return fmt.Errorf("wildcard must lead the domain rule %q", raw)
		}
		if strings.HasPrefix(d, "*.") && strings.TrimPrefix(d, "*.") == "" {
			return fmt.Errorf("invalid wildcard rule %q", raw)
		}
		p.domains = append(p.domains, d)
	}
	for _, raw := range p.CIDRs {
		n, err := parseNetwork(raw)
		if err != nil {
			return fmt.Errorf("invalid cidr %q: %w", raw, err)
		}
		p.nets = append(p.nets, n)
	}
	for _, raw := range p.Exclusions {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			p.exIPs = append(p.exIPs, ip)
			continue
		}
		if n, err := parseNetwork(raw); err == nil {
			p.exNets = append(p.exNets, n)
			continue
		}
		d := normalizeDomain(raw)
		if d == "" || strings.Contains(d, " ") {
			return fmt.Errorf("invalid exclusion %q", raw)
		}
		p.domains = append(p.domains, "!"+d)
	}
	for _, w := range p.Windows {
		if _, err := time.Parse("15:04", w.Start); err != nil {
			return fmt.Errorf("invalid window start %q", w.Start)
		}
		if _, err := time.Parse("15:04", w.End); err != nil {
			return fmt.Errorf("invalid window end %q", w.End)
		}
	}
	for _, verb := range p.AllowedVerbs {
		if strings.TrimSpace(verb) == "" {
			return errors.New("empty allowed verb")
		}
	}
	for _, label := range p.RequiredLabels {
		if strings.TrimSpace(label) == "" {
			return errors.New("empty required label")
		}
	}
	return nil
}

func parseNetwork(raw string) (*net.IPNet, error) {
	s := strings.TrimSpace(raw)
	if ip := net.ParseIP(s); ip != nil {
		bits := 128
		if ip.To4() != nil {
			bits = 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, err
	}
	return n, nil
}

func normalizeDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func matchDomain(pattern, host string) bool {
	if pattern == "" || host == "" || net.ParseIP(host) != nil {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		base := strings.TrimPrefix(pattern, "*.")
		return strings.HasSuffix(host, "."+base)
	}
	if host == pattern {
		return true
	}
	return strings.HasSuffix(host, "."+pattern)
}

func containsIP(ip net.IP, nets []*net.IPNet) (string, bool) {
	if ip == nil {
		return "", false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return n.String(), true
		}
	}
	return "", false
}

// Evaluate applies exclusions, labels, time windows, verbs, and allow rules in
// that order. A denied decision always carries the reason for the denial.
func (p *Policy) Evaluate(t target.Target, verb string, labels []string, at time.Time) Decision {
	if p == nil {
		return Decision{Reason: "nil policy"}
	}
	ip := net.ParseIP(t.Host)
	for _, d := range p.domains {
		if strings.HasPrefix(d, "!") && matchDomain(strings.TrimPrefix(d, "!"), t.Host) {
			return Decision{Reason: "excluded by domain " + strings.TrimPrefix(d, "!")}
		}
	}
	for _, excluded := range p.exIPs {
		if ip != nil && ip.Equal(excluded) {
			return Decision{Reason: "excluded by address"}
		}
	}
	if _, ok := containsIP(ip, p.exNets); ok {
		return Decision{Reason: "excluded by range"}
	}
	if missing := missingLabels(p.RequiredLabels, labels); len(missing) > 0 {
		return Decision{Reason: "missing labels: " + strings.Join(missing, ", ")}
	}
	if len(p.Windows) > 0 && !inAnyWindow(p.Windows, at.UTC()) {
		return Decision{Reason: "outside time window"}
	}
	if strings.TrimSpace(verb) != "" {
		found := false
		for _, allowed := range p.AllowedVerbs {
			if strings.EqualFold(strings.TrimSpace(verb), allowed) {
				found = true
				break
			}
		}
		if !found {
			return Decision{Reason: "verb not allowed: " + verb}
		}
	}
	for _, d := range p.domains {
		if strings.HasPrefix(d, "!") {
			continue
		}
		if matchDomain(d, t.Host) {
			return Decision{Allowed: true, Reason: "allowed", Rule: "domain:" + d}
		}
	}
	if rule, ok := containsIP(ip, p.nets); ok {
		return Decision{Allowed: true, Reason: "allowed", Rule: "range:" + rule}
	}
	return Decision{Reason: "no matching allow rule"}
}

func missingLabels(required, present []string) []string {
	set := make(map[string]bool, len(present))
	for _, l := range present {
		set[l] = true
	}
	var missing []string
	for _, l := range required {
		if !set[l] {
			missing = append(missing, l)
		}
	}
	return missing
}

func minuteOfDay(t time.Time) int {
	return t.Hour()*60 + t.Minute()
}

func inAnyWindow(windows []Window, at time.Time) bool {
	now := minuteOfDay(at)
	for _, w := range windows {
		start, _ := time.Parse("15:04", w.Start)
		end, _ := time.Parse("15:04", w.End)
		a := minuteOfDay(start)
		b := minuteOfDay(end)
		if a <= b {
			if now >= a && now < b {
				return true
			}
			continue
		}
		if now >= a || now < b {
			return true
		}
	}
	return false
}
