# Optional hardened verification

These notes are for reviewers who want to confirm the defect beyond the
default benign probe. They are not part of the default code path.

## 1. Delivery step

On firmware 2.05WWB02, submitting the module document directly to
`POST /pigwidgeon.cgi?ACTIONS=SETCFG` (without the preceding
`POST /hedwig.cgi` request) produced no execution evidence in testing, so
the documented chain uses the hedwig step for delivery. The hedwig handler
performs no session validation; SETCFG and ACTIVATE still require an
administrator session.

## 2. Delayed activation

`ACTIONS=ACTIVATE` also accepts a `DELAY_ACTIVATE` query parameter (seconds),
which the handler passes to the `xmldbc -t "wandact:<delay>:..."` timer
(`FUN_00015b18`). A non-zero delay can be used to observe the scheduled
script in `/var/run/wand_activate_<pid>.sh` before it runs. The file is
deleted by the script itself after execution, so capture it promptly. The
default probe does not set this parameter.

## 3. Risk notes

- **Do not use `ACTIONS=SAVE`.** It runs `/etc/scripts/dbsave.sh`, which
  would persist the runtime state into the configuration store. The default
  probe never calls it.
- A weaponized payload (for example a shell listener) is not shipped here.
  If one is used in an isolated, authorized environment, kill the process
  afterwards and reboot the device to clear any runtime state.
- `ACTIVATE` deletes `/runtime/services/dirty` and the script deletes
  itself. If the ACTIVATE request is never delivered, reboot the device to
  clear the runtime node.
- Run only against owned devices or an isolated emulator. Do not expose the
  management interface to untrusted networks.