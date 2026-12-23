# D-Link DIR-868L B1 2.05WWB02 — pigwidgeon.cgi service command injection

## Summary

| Field | Value |
|---|---|
| Vendor | D-Link |
| Product | DIR-868L Wireless AC1750 Dual-Band Gigabit Router |
| Hardware revision | B1 |
| Tested firmware | 2.05WWB02 (buildver 2.05, buildno gbbf, buildrev b02, hwver B1, fw_sign wrgac02_dlink.2013gui_dir868lb) |
| CWE | CWE-78 OS command injection |
| Entry point | `POST /pigwidgeon.cgi?ACTIONS=SETCFG` and `?ACTIONS=ACTIVATE` (handler `FUN_00015b18` in `/htdocs/cgibin`) |
| Sink | `/htdocs/webinc/wand.php:81` |
| Auth required | Yes for SETCFG/ACTIVATE — a valid administrator session; `POST /hedwig.cgi` only delivers the payload and performs no session validation |
| Impact | Arbitrary command execution as root through `/var/run/wand_activate_<pid>.sh` |

## Relationship to other disclosures

**CVE-2026-152603** covers the same `service` argument of `pigwidgeoncgi_main`
and `/htdocs/webinc/wand.php` on D-Link **DIR-629** 1.03.B01_CN; it is a
different product and does not cover DIR-868L. **CVE-2026-108804** covers
`pigwidgeon.cgi` on TRENDnet models, also a different vendor. **CVE-2018-10957**
documents CSRF in `hedwig.cgi` and `pigwidgeon.cgi` on DIR-868L; that is a
different weakness class, although the injection sequence here is also
reachable cross-site, so the two compose. The same PHP file also builds an
unescaped setcfg include path at `wand.php:45`; that related weakness is not
exercised by this probe.

## Threat model and prerequisites

- The management web interface is reachable over plaintext HTTP from the
  attacker's position (LAN side in the tested environment).
- An administrator session is required for SETCFG/ACTIVATE. On the tested
  image the default administrator password is empty and `/goform/form_login`
  performs no captcha check, so the barrier is nominal.
- The payload itself can be pre-positioned through `POST /hedwig.cgi` without
  a session; that delivery step alone does not execute anything.

## Mechanism

1. Every CGI under `/htdocs/web/` is a symbolic link to the single stripped
   ARM binary `/htdocs/cgibin`, which dispatches on `argv[0]`. The hedwig
   handler stores the POST body as XML under
   `/runtime/session/<uid>/postxml/module:1`.
2. `POST /pigwidgeon.cgi?ACTIONS=SETCFG` validates the session and runs
   `wand.php`. The script copies the `service` element into
   `/runtime/services/dirty/service:N/name` **before** checking the module
   validity (`wand.php:32` versus `:39`). No service-name whitelist and no
   escaping are applied.
3. `POST /pigwidgeon.cgi?ACTIONS=ACTIVATE` writes one shell line per dirty
   entry into `/var/run/wand_activate_<pid>.sh`:

   ```php
   writescript("a", "service ".$svc." restart\n");
   ```

   The handler schedules the script with
   `xmldbc -t "wandact:<delay>:sh /var/run/wand_activate_<pid>.sh"`, and the
   service manager executes it as root. The `service` value is concatenated
   without quoting, so shell metacharacters break out of the intended
   `service <name> restart` command.

## Environment and dependencies

- An owned or explicitly authorized DIR-868L B1 running 2.05WWB02, or its
  isolated FirmAE full-system QEMU instance. All dynamic results in this
  repository were obtained on the FirmAE full-system QEMU emulation; no
  physical device was available.
- Python 3 and the `requests` package.

## Repository layout

- `poc.py`: the only entry point; HNAP1 login, hedwig delivery, SETCFG,
  ACTIVATE, serial-console evidence.
- `hnap_common.py`: two-step HMAC-MD5 HNAP1 login helper.
- `evidence/`: three consecutive run logs and the evidence rules.
- `experiments/`: optional hardened-verification notes. No weaponized
  payload is shipped.

## Reproduction steps

1. Start the authorized device or isolated emulator and confirm the web
   interface answers on plaintext HTTP.
2. Run the probe with the device address and (for automatic execution
   evidence) the emulator serial log:

   ```bash
   HNAP_HOST=<router-ip> SERIAL_LOG=<serial-log-path> python3 poc.py
   ```

   Set `HNAP_PWD` only if the administrator password is not the default
   empty value; set `HNAP_PORT` if HTTP is not on port 80.
3. Read the verdict and the exit code.

## Expected output

Verbatim output of `evidence/poc_run1.log`:

```text
[+] HNAP1 login ok (session secrets not displayed)
[*] hedwig delivery accepted
[*] SETCFG: HTTP 200, Result=OK
[*] ACTIVATE: HTTP 200, Result=OK
[*] waiting for the scheduled script to run as root ...
    serial | PWNED_BY_HEDWIG_PIGWIDGEON
[VULNERABLE] stored service value broke out of the activation script and executed as root (see serial line above)
exit code: 0
```

## Three-state verdicts

| Verdict | Meaning | Exit code |
|---|---|---|
| `[VULNERABLE]` | SETCFG/ACTIVATE accepted and the marker appeared on the serial console | 0 |
| `[NOT VULNERABLE]` | The handler explicitly rejected SETCFG or ACTIVATE | 1 |
| `[INCONCLUSIVE]` | Login, transport, session or serial evidence failed; manual review needed | 2 |

An environment failure is never reported as patched.

## Boundaries

- ACTIVATE requires a valid administrator session; the complete chain is not
  claimed as unauthenticated. The unauthenticated part is payload delivery
  through `hedwig.cgi`.
- Only firmware 2.05WWB02 was tested; the earliest affected version is
  unknown.
- Execution is not persistent: the handler deletes `/runtime/services/dirty`
  and the script removes itself with `rm -f $0`. No configuration value is
  modified by the default path.
- Exploitation from outside the LAN was not demonstrated.
- The default payload only writes a marker to the serial console; no shell
  listener, uploaded file, credential change or destructive action is used.

## Payload policy

The default `service` value is
`ZZ;echo PWNED_BY_HEDWIG_PIGWIDGEON>/dev/console;#`. It terminates the
intended command, writes one marker line to the console and comments out the
remainder. The XML request body contains `&gt;` (the device stores and uses
the decoded `>` character).

## Evidence

`evidence/` holds three byte-identical run logs from 2026-12-21, each ending
with `[VULNERABLE]` and exit code 0 (same MD5). See `evidence/README.md` for
rules and the serial-console excerpt.

## Disclosure

The product is end-of-life and no longer supported by D-Link (EOL
announcement: https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10397).
This issue is submitted directly to VulDB for coordinated disclosure and
CVE assignment.

CVE: Pending

## Disclaimer

Use only against devices you own or are explicitly authorized to test.