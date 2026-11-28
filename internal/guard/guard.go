// Package guard turns a policy decision into an execution or dry-run outcome.
package guard

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/policy"
	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/target"
)

// Plan describes the target, verb, labels, and command under consideration.
type Plan struct {
	Target  string   `json:"target"`
	Verb    string   `json:"verb"`
	Labels  []string `json:"labels"`
	Command []string `json:"command"`
}

// Decide parses the target and evaluates the plan.
func Decide(p *policy.Policy, plan Plan, at time.Time) (policy.Decision, target.Target, error) {
	t, err := target.Parse(plan.Target)
	if err != nil {
		return policy.Decision{}, t, err
	}
	if p == nil {
		return policy.Decision{}, t, fmt.Errorf("nil policy")
	}
	return p.Evaluate(t, plan.Verb, plan.Labels, at), t, nil
}

func shellQuote(arg string) string {
	if arg == "" {
		return "''"
	}
	if !strings.ContainsAny(arg, " \t\n'\"$&;|*?\\()<>") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
}

// CommandLine renders a command as readable shell text.
func CommandLine(command []string) string {
	parts := make([]string, 0, len(command))
	for _, arg := range command {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

// Execute evaluates the plan and either prints it or runs it. Dry-run never
// reaches command execution. Exit codes follow the CLI convention.
func Execute(p *policy.Policy, plan Plan, at time.Time, dryRun bool, stdout, stderr io.Writer) int {
	decision, t, err := Decide(p, plan, at)
	if err != nil {
		fmt.Fprintf(stderr, "guard: %v\n", err)
		return 2
	}
	if !decision.Allowed {
		fmt.Fprintf(stderr, "denied: %s (%s)\n", decision.Reason, t.Host)
		return 1
	}
	if dryRun {
		fmt.Fprintf(stdout, "would run: %s\n", CommandLine(plan.Command))
		return 0
	}
	if len(plan.Command) == 0 {
		fmt.Fprintln(stderr, "guard: no command supplied")
		return 2
	}
	cmd := exec.Command(plan.Command[0], plan.Command[1:]...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "guard: command failed: %v\n", err)
		return 1
	}
	return 0
}
