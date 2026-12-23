# Evidence

Evidence set for the pigwidgeon.cgi service command-injection finding, in the
order it should be archived:

1. Two to three full run logs of `python3 poc.py` (the complete terminal
   output including the verdict line and exit code 0).
2. The serial-console line showing the injected marker
   `PWNED_BY_HEDWIG_PIGWIDGEON`, which the scheduled script executes as root.
3. Cleanup statement: the handler deletes `/runtime/services/dirty` after
   ACTIVATE and the script removes itself with `rm -f $0`; the default path
   writes nothing to the persistent configuration.

Redaction rules:

- Remove real passwords, `HNAP_AUTH` HMAC values, `uid` cookies, and any
  session material. The default PoC never prints them; do not add them.
- Remove internal host paths and real intranet addresses.
- Do not fabricate logs or screenshots. Asserted-but-unobserved output is
  not evidence.
- Serial-console excerpts must be verbatim except for redactions; state any
  redaction inline.

Actual sanitized run logs:

Three consecutive end-to-end runs of the current `poc.py` on 2026-12-21
against the FirmAE full-system QEMU emulation of firmware 2.05WWB02. Each
log is the verbatim terminal output; each run exited with code 0 and the
three logs are byte-identical (MD5 `ff8315413a2a48baf85d278a87e59ac9`). The
default PoC never prints session material, so nothing was redacted —
nothing sensitive was printed.

- `poc_run1.log`: `[VULNERABLE]`; serial shows
  `PWNED_BY_HEDWIG_PIGWIDGEON`.
- `poc_run2.log`: same verdict, same execution evidence.
- `poc_run3.log`: same verdict, same execution evidence.

Serial-console excerpt (one run, verbatim; the marker is the output of the
injected `echo` redirected to `/dev/console`):

```text
PWNED_BY_HEDWIG_PIGWIDGEON
```