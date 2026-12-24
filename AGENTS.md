# Goshark Agent & Code Guidelines

## Philosophy

- **Clarity over cleverness:** Code should be easy to read, reason about, and maintain.
- **Minimalism:** Only build what is needed. Avoid overengineering and premature abstraction.
- **Testability:** Every core function should be covered by meaningful, fast, and deterministic tests.
- **Documentation:** Every exported function, type, and package must have a clear doc comment.
- **Cross-platform:** Code must work on Windows, Linux, and macOS.

---

## Project Structure

- `cmd/goshark/` — CLI entrypoint and argument parsing.
- `internal/capture/` — Packet capture (live and from file).
- `internal/decode/` — Packet decoding and summary extraction.
- `internal/filter/` — Protocol and display filtering logic.
- `internal/render/` — Terminal and (future) web rendering.
- `internal/server/` — (Planned) Web server for browser UI.
- `internal/packet/` — Packet tree and field extraction.

---

## Coding Standards

- **Functions:** Small, single-responsibility. Exported only if needed outside the package.
- **Error handling:** Always check errors. Return early on error.
- **Logging:** Use `log` for errors and diagnostics, not for normal flow.
- **Dependencies:** Prefer standard library and well-maintained, widely-used packages.
- **Testing:** Use Go’s `testing` package. Cover edge cases and error paths.
- **Naming:** Be explicit and consistent. Avoid abbreviations unless idiomatic.

---

## Testing

- Every feature and bug fix must include automated tests for its behavior, including relevant edge and error cases; do not rely on manual testing alone.
- Place tests in the same package, named `*_test.go`.
- Use table-driven tests for logic with multiple cases.
- Mock external dependencies (e.g., file reads, network) for deterministic tests.
- Run relevant targeted tests during development and `go test ./...` before completing work or committing.

---

## Documentation

- Each package must have a `doc.go` with a package comment.
- Each exported type/function must have a doc comment.
- Keep README and this file up to date with major changes.

---

## Example: Minimal, Testable Function

```go
// SummarizePacket returns a summary string for a packet.
func SummarizePacket(pkt gopacket.Packet) string {
    // ...implementation...
}
```

---

## Contributions

- Keep PRs focused and small.
- Write or update tests for all new code.
- Update documentation as needed.
- Review code for clarity, not just correctness.

---

## Future Agents

- Web server and browser UI (see `goshark-poc.md` for planned architecture).

---
