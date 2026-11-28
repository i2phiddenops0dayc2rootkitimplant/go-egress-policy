# go-egress-policy

A standard-library policy engine for operator-side scope control. It reads a
JSON policy with allowed domains and ranges, exclusions, command verbs, UTC
time windows, and required labels, then answers decisions locally. It performs
no network calls and starts no process during evaluation.

## Subcommands

- `check` evaluates one target and prints `allow` or `deny`.
- `guard` evaluates a plan and either prints a dry run or executes the command.
- `log` appends one HMAC-signed decision to a JSONL file.
- `report` verifies signatures and summarizes a log.

## Build

```sh
go build -o egresspolicy ./cmd/egresspolicy
```

Go 1.22 or later, standard library only.

## Policy format

`examples/policy.json` shows every supported field:

```json
{
  "domains": ["example.com", "*.example.net"],
  "cidrs": ["192.0.2.0/24", "203.0.113.10"],
  "exclusions": ["bad.example.com", "198.51.100.0/24"],
  "allowed_verbs": ["scan", "review"],
  "windows": [{"start": "09:00", "end": "17:00"}],
  "required_labels": ["engagement-42"]
}
```

Bare addresses are accepted in `cidrs` and treated as single hosts. A base
domain covers its subdomains; a leading wildcard covers subdomains only.
Exclusions may be domains, addresses, or ranges and are checked first. A
window whose end is earlier than its start wraps past midnight.

## Usage

```sh
./egresspolicy check \
  --policy examples/policy.json \
  --target www.example.com --verb scan \
  --labels engagement-42 --at 2026-03-04T10:30:00Z

./egresspolicy guard \
  --policy examples/policy.json \
  --target example.com --verb scan --dry-run -- probe example.com
```

The second command prints `would run: probe example.com` and never starts the
process. Removing `--dry-run` executes it after an allow decision. A deny
decision never executes anything.

## Signed log

Create a key once and append decisions:

```sh
./egresspolicy log --key /tmp/policy.key --generate-key \
  --log /tmp/decisions.jsonl --target example.com \
  --verb scan --allowed --reason allowed --rule domain:example.com

./egresspolicy report --key /tmp/policy.key \
  --log /tmp/decisions.jsonl --format markdown
```

Each line holds an `entry` object and an HMAC-SHA256 `signature` over the
compact JSON form of that entry. `report` recalculates the signature for every
line and counts valid, invalid, and malformed records. Keep the key outside the
log directory and protect it with file permissions.

## Exit codes

- `0`: success or an allowed decision.
- `1`: a denied decision or an I/O failure.
- `2`: invalid arguments or an unusable policy or key.

## Limitations

Hosts are compared as text. Names are not resolved, aliases are not followed,
and certificate data is not inspected. A URL target contributes only its host;
its path is ignored. Signature verification covers integrity of each line, not
the authenticity of the machine that wrote it.

## Tests

```sh
go test ./...
```

Maintained by i2phiddenops0dayc2rootkitimplant.
