# Watchman Security Model (Phase 1)

## Phase 1 Scope & Honest Boundaries

Watchman is built across six structured phases. **Phase 1 implements the configuration, CLI, and secure filesystem foundation only.**

Currently enforced in Phase 1:
- Strict single-document YAML decoding (`KnownFields(true)`) to prevent silent typo drops or trailing-document smuggling.
- Fail-closed security-boolean defaults when fields are omitted or `null`.
- Path traversal checks for relative `file_sentry.watch_paths`.
- Bounded, nonblocking (`O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` on Unix), `os.SameFile`-verified reads via `internal/securefile`.
- Strict Unix file-mode checks (`internal/secperm`) rejecting world-accessible or foreign-writable credential/config files (on Windows, Go `fs.FileMode` does not expose NTFS ACLs, so POSIX mode checks do not enforce ACLs and operators must enforce NTFS ACLs externally).
- Crash-safe temp-file + `fsync` + atomic rename/hard-link writes via `internal/atomicfile`.
- Command-group argument guarding (`guardGroupingCommands`) so mistyped subcommands fail non-zero rather than printing help and exiting `0`.

**Not yet implemented in Phase 1** (scheduled for Phases 2–5):
- HTTP/HTTPS/WebSocket proxy listeners and URL/DLP/SSRF/prompt-injection scanners (Phase 2 & 3)
- MCP stdio/HTTP/WS mediation and tool policy enforcement (Phase 3)
- Kill switch runtime, adaptive enforcement, OS sandboxing, and host containment (Phase 4)
- Signed action receipts, hash-chained flight recorder, and offline verifier (Phase 5)
