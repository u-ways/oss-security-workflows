# Severity gates: one grammar for every <scan>-fail-on input.
#   CRITICAL | HIGH | MEDIUM | LOW (case-insensitive), or empty for report only.
#   "|fixed" counts only findings with a fixed version, or a "Malicious package: "
#   title (removing the package is the fix); only the inputs listed in
#   fixed_gate_inputs accept it. The inputs in no_critical_gate_inputs reject
#   CRITICAL, which their scanner never reports. UNKNOWN findings never fail a gate.

def severity_order: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
def severity_rank: . as $s | (severity_order | index($s)) // 4;

# The gate inputs whose findings carry fixed-version data. The one place that
# lists them; later changes add their inputs here.
def fixed_gate_inputs: ["sca-fail-on", "osv-scanner-fail-on", "container-scan-fail-on"];

# The gate inputs of scanners whose highest level is HIGH.
def no_critical_gate_inputs: ["zap-fail-on"];

# The title prefix of a malicious-package finding, which |fixed always counts.
def malicious_prefix: "Malicious package: ";

# The default gate of every scan. security.yml's input defaults must match.
def default_gates: {
  "sca-fail-on": "HIGH|fixed",
  "licences-fail-on": "HIGH",
  "sast-fail-on": "HIGH",
  "secrets-fail-on": "HIGH",
  "iac-fail-on": "HIGH",
  "workflow-lint-fail-on": "HIGH",
  "container-scan-fail-on": "CRITICAL|fixed",
  "dependency-review-fail-on": "HIGH",
  "scorecard-fail-on": "",
  "osv-scanner-fail-on": "HIGH|fixed",
  "codeql-fail-on": "HIGH",
  "trufflehog-fail-on": "HIGH",
  "zap-fail-on": "HIGH"
};

def gate_trim: (. // "") | tostring | gsub("^\\s+|\\s+$"; "");

# gate_problem($input): the problem with a raw gate value, or null when valid.
def gate_problem($input):
  gate_trim as $v
  | ($input | IN(fixed_gate_inputs[])) as $fixable
  | if $v == "" then null
    elif ($v | ascii_upcase | test("^(CRITICAL|HIGH|MEDIUM|LOW)(\\|FIXED)?$") | not) then
      "\($input) must be one of CRITICAL, HIGH, MEDIUM, LOW (case-insensitive)"
      + (if $fixable then ", optionally followed by |fixed," else "" end)
      + " or empty for report only; got \"\($v)\"."
    elif ($v | ascii_upcase | endswith("|FIXED")) and ($fixable | not) then
      "\($input) does not accept |fixed; only the inputs whose findings carry fixed-version data do: \(fixed_gate_inputs | join(", "))."
    elif ($v | ascii_upcase | startswith("CRITICAL")) and ($input | IN(no_critical_gate_inputs[])) then
      "\($input) does not accept CRITICAL, because this scanner never reports it; use HIGH, MEDIUM, LOW or empty for report only."
    else null
    end;

# gate_normalise: the canonical form of a valid gate value ("HIGH|fixed", "").
def gate_normalise:
  gate_trim as $v
  | if $v == "" then "" else ($v | ascii_upcase | sub("\\|FIXED$"; "|fixed")) end;

# gate_blocking($fail_on): true for a finding that the gate counts.
def gate_blocking($fail_on):
  ($fail_on | gate_normalise) as $g
  | if $g == "" then false
    else ($g | split("|")) as $parts
      | .excluded == null
        and .severity != "UNKNOWN"
        and ((.severity | severity_rank) <= ($parts[0] | severity_rank))
        and (($parts | length) == 1 or .fixable == true or ((.title // "") | startswith(malicious_prefix)))
    end;

# gate_eval($fail_on): {fail_on, breached, blocking} for a findings array.
def gate_eval($fail_on):
  ([.[] | select(gate_blocking($fail_on))] | length) as $n
  | {fail_on: ($fail_on | gate_normalise), breached: ($n > 0), blocking: $n};

# gate_record($input; $fail_on): the gate object of a findings document.
def gate_record($input; $fail_on):
  .findings as $f
  | {input: $input}
    + ($f | gate_eval($fail_on))
    + {default: ($f | gate_eval(default_gates[$input] // ""))};
