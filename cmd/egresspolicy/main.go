// Command egresspolicy evaluates operator scope rules and records decisions.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/audit"
	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/guard"
	"github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/policy"
	reportpkg "github.com/i2phiddenops0dayc2rootkitimplant/go-egress-policy/internal/report"
)

const version = "egresspolicy 1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "--help", "-h", "help":
		usage(stdout)
		return 0
	case "--version":
		fmt.Fprintln(stdout, version)
		return 0
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "guard":
		return runGuard(args[1:], stdout, stderr)
	case "log":
		return runLog(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "egresspolicy: unknown subcommand %q\n", args[0])
		usage(stderr)
		return 2
	}
}

func usage(out io.Writer) {
	fmt.Fprintln(out, "Usage: egresspolicy <command> [options]")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Commands: check, guard, log, report")
	fmt.Fprintln(out, "  check   evaluate a target and print allow or deny")
	fmt.Fprintln(out, "  guard   evaluate, then print a dry run or execute the command")
	fmt.Fprintln(out, "  log     append one signed decision to a JSONL log")
	fmt.Fprintln(out, "  report  verify signatures and summarize a log")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Run 'egresspolicy <command> --help' for command options.")
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func loadPolicy(path string) (*policy.Policy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("--policy is required")
	}
	return policy.Load(path)
}

func splitLabels(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseAt(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Now(), nil
	}
	return time.Parse(time.RFC3339, raw)
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("check", stderr)
	var policyPath, targetRaw, verb, labelsRaw, atRaw string
	fs.StringVar(&policyPath, "policy", "", "path to the JSON policy")
	fs.StringVar(&targetRaw, "target", "", "target host, address, or URL")
	fs.StringVar(&verb, "verb", "", "command verb to check")
	fs.StringVar(&labelsRaw, "labels", "", "comma-separated labels")
	fs.StringVar(&atRaw, "at", "", "RFC3339 time for the decision; defaults to now")
	if err := fs.Parse(args); err != nil {
		return flagResult(err)
	}
	at, err := parseAt(atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: invalid --at: %v\n", err)
		return 2
	}
	p, err := loadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 2
	}
	plan := guard.Plan{Target: targetRaw, Verb: verb, Labels: splitLabels(labelsRaw)}
	decision, t, err := guard.Decide(p, plan, at)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 2
	}
	if decision.Allowed {
		fmt.Fprintf(stdout, "allow %s rule=%s\n", t.Host, decision.Rule)
		return 0
	}
	fmt.Fprintf(stdout, "deny %s reason=%s\n", t.Host, decision.Reason)
	return 1
}

func runGuard(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("guard", stderr)
	var policyPath, targetRaw, verb, labelsRaw, atRaw string
	var dryRun bool
	fs.StringVar(&policyPath, "policy", "", "path to the JSON policy")
	fs.StringVar(&targetRaw, "target", "", "target host, address, or URL")
	fs.StringVar(&verb, "verb", "", "command verb to check")
	fs.StringVar(&labelsRaw, "labels", "", "comma-separated labels")
	fs.StringVar(&atRaw, "at", "", "RFC3339 time for the decision; defaults to now")
	fs.BoolVar(&dryRun, "dry-run", false, "print the command without executing it")
	if err := fs.Parse(args); err != nil {
		return flagResult(err)
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "egresspolicy: guard needs a command after the flags")
		return 2
	}
	at, err := parseAt(atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: invalid --at: %v\n", err)
		return 2
	}
	p, err := loadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 2
	}
	plan := guard.Plan{Target: targetRaw, Verb: verb, Labels: splitLabels(labelsRaw), Command: cmdArgs}
	return guard.Execute(p, plan, at, dryRun, stdout, stderr)
}

func runLog(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("log", stderr)
	var logPath, keyPath, targetRaw, verb, reason, rule, labelsRaw string
	var allowed, generate bool
	fs.StringVar(&logPath, "log", "", "path to the JSONL log")
	fs.StringVar(&keyPath, "key", "", "path to the local HMAC key file")
	fs.StringVar(&targetRaw, "target", "", "target recorded in the entry")
	fs.StringVar(&verb, "verb", "", "verb recorded in the entry")
	fs.StringVar(&reason, "reason", "", "decision reason")
	fs.StringVar(&rule, "rule", "", "matching rule, if any")
	fs.StringVar(&labelsRaw, "labels", "", "comma-separated labels")
	fs.BoolVar(&allowed, "allowed", false, "record an allowed decision")
	fs.BoolVar(&generate, "generate-key", false, "create a new key file when it is missing")
	if err := fs.Parse(args); err != nil {
		return flagResult(err)
	}
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(keyPath) == "" {
		fmt.Fprintln(stderr, "egresspolicy: --log and --key are required")
		return 2
	}
	if _, err := os.Stat(keyPath); os.IsNotExist(err) && generate {
		key, err := audit.NewKey()
		if err != nil {
			fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
			return 1
		}
		if err := os.MkdirAll(dirOf(keyPath), 0o755); err != nil {
			fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
			return 1
		}
		if err := os.WriteFile(keyPath, []byte(key+"\n"), 0o600); err != nil {
			fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
			return 1
		}
	}
	key, err := audit.LoadKey(keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 2
	}
	decision := audit.Entry{
		Target:  targetRaw,
		Verb:    verb,
		Allowed: allowed,
		Reason:  reason,
		Rule:    rule,
		Labels:  splitLabels(labelsRaw),
	}
	if err := audit.Append(logPath, key, decision); err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "appended decision for %s\n", targetRaw)
	return 0
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("report", stderr)
	var logPath, keyPath, format string
	fs.StringVar(&logPath, "log", "", "path to the JSONL log")
	fs.StringVar(&keyPath, "key", "", "path to the local HMAC key file")
	fs.StringVar(&format, "format", "markdown", "report format: markdown or json")
	if err := fs.Parse(args); err != nil {
		return flagResult(err)
	}
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(keyPath) == "" {
		fmt.Fprintln(stderr, "egresspolicy: --log and --key are required")
		return 2
	}
	if format != "markdown" && format != "json" {
		fmt.Fprintf(stderr, "egresspolicy: unknown format %q\n", format)
		return 2
	}
	key, err := audit.LoadKey(keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 2
	}
	records, err := audit.Read(logPath, key)
	if err != nil {
		fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
		return 1
	}
	summary := reportpkg.Summarize(records)
	if format == "json" {
		b, err := reportpkg.JSON(summary)
		if err != nil {
			fmt.Fprintf(stderr, "egresspolicy: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(b)
		return 0
	}
	_, _ = stdout.Write(reportpkg.Markdown(summary))
	return 0
}

func dirOf(path string) string {
	if idx := strings.LastIndexByte(path, '/'); idx > 0 {
		return path[:idx]
	}
	return "."
}

func flagResult(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}
