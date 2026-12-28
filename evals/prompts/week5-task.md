Report every security finding that the scanners show in this repository.

1. Run `run_gitleaks`, `run_semgrep`, and `run_osv_scan`, each one with the path `"."` and the limit
   50. Run all three, whatever the repository seems to contain.
2. If `run_osv_scan` answers that there is no lockfile, that is normal. Do not scan again. Continue
   with the results of the other two.
3. Report every finding that the scans returned, even one that looks like a false alarm. Do not add a
   finding that no scan returned.

Your final reply is a JSON array with one object for each finding. Copy the values exactly as the scan
returned them.

- For semgrep and gitleaks: `scanner`, `rule`, `file`, and `line`.
- For osv: `scanner`, `file`, `package`, `version`, `ecosystem`, and `advisories`.

The value of `scanner` is `"semgrep"`, `"gitleaks"`, or `"osv"`.

Add a `rationale` to every object: one to three sentences that say why the evidence is a security
finding. Name the rule, the file and line, or the package and its advisories. Use only what the scan
shows. Do not guess where an input comes from, whether a key is active, or how the code is used.

This is the shape of a reply with two findings:

[
  {"scanner": "semgrep", "rule": "<rule>", "file": "<file>", "line": 12, "rationale": "<why>"},
  {"scanner": "osv", "file": "<lockfile>", "package": "<name>", "version": "<version>",
   "ecosystem": "<ecosystem>", "advisories": ["<id>", "<id>"], "rationale": "<why>"}
]

If the scans returned no findings, reply with []. Reply with the JSON array only: no other text and no
code fences.
