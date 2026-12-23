# Security Policy & Threat Model

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` | Yes |
| `< 0.2.0` | Upgrade to `0.2.0+` |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities in `pyanvil`.

Send vulnerability reports privately to **[sirwonka.dev@gmail.com](mailto:sirwonka.dev@gmail.com?subject=SECURITY%20DISCLOSURE%20-%20pyanvil)** including:
- Affected command or module (`scan`, `probe`, `ratchet`, `bench`, or `mcp`).
- Minimal reproduction steps or proof-of-concept input.
- Impact assessment.

We acknowledge valid reports within **48 hours** and coordinate remediation prior to public disclosure.

---

## Operator controls

- `pyanvil_scan_source` parses Python using the AST without importing target modules. Static checks have limited coverage. Review the files included in the report.
- `pyanvil mcp` resolves paths and target modules under `--workspace-root` (default working directory). It rejects traversal and linked path components. Scan directories skip linked children.
- Only enable `--enable-execution` for trusted applications, lockfiles and controller code. These three tools may execute startup hooks, call functions, issue writes or access the network. Check the target interpreter and packages before supplying `--python` at startup. Clients cannot select an executable.
- Dynamic MCP calls and CLI `probe --python` use a timeout and isolated Python startup. The worker inherits only `PATH`, `SYSTEMROOT`, `PATHEXT`, `COMSPEC`, `TEMP`, `TMP`, `LANG` and `LC_ALL`. Keep these values trusted. Ambient `PYTHONPATH` is excluded. Direct CLI probes without `--python`, ratchet and benchmark commands may run in process with full operator privileges.

## MCP protocol and trust

The stdio server supports MCP through `2025-11-25`. It reads bounded JSON lines (65,536 characters), rejects duplicate keys and non-finite numbers, and accepts only strings and integers for request IDs. Omitting the ID denotes a notification and never dispatches a tool. Explicit null IDs are invalid.

Malformed calls and unknown tools return protocol errors. Invalid inputs to known tools and execution failures return `isError: true`. Inspect the returned verdict or findings even when `isError` is false. Each tool declares four boolean hints and rejects extra argument properties. Treat hints, repository content and tool output as untrusted data. Keep client approval enabled for code execution, writes and disclosure.

Run the installed server in a dedicated, trusted workspace. Path checks cannot prevent concurrent replacement of files by another local process. Use a disposable container with restricted mounts and egress for untrusted workloads. Child environment filtering does not restrict access to files, other processes, or network resources available to the OS account.
