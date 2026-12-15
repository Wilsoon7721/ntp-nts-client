# Changelog

Each version's section here is also its GitHub release notes, and what the
tray's "What's new" link opens.

## Unreleased

- Bound clock corrections after outages and source changes without changing the
  existing controller tuning (128 ms step threshold, 500 ppm slew limit,
  16-point frequency window, `4 * poll` time constant, 64 s poll default).
  Corrections above 128 ms now require three consecutive, consistent
  measurements of the same source before one step is applied (authenticated
  for NTS; explicitly selected legacy plain NTP remains unauthenticated);
  pending measurements never change the phase, and single outliers,
  inconsistent values, holdover and suspend/resume/source changes reset the
  streak. Offsets beyond ±1 hour are never auto-stepped: status reports
  `Manual correction needed` / `manual-needed` (and the log a manual hint)
  instead. Status adds an optional `correction_state`
  (`synchronized`/`measuring`/`pending-large-correction`/`manual-needed`/
  `holdover`) so pending or manual states are not shown as synced; `--status`
  prints it and older clients ignore it. Forward/backward steps and their
  impact on running applications are documented, and frequency estimation
  remains isolated across suspend and source boundaries with frequency-only
  holdover and the existing stop rate reset. Trace-based tests compare stable
  LAN, outlier, outage, source-change, gross-error and holdover scenarios.
  Manual correction starts a fresh drift window without losing calibration.
- Reject malformed Next Protocol and End of Message records during NTS key exchange.
- Add `--check-nts <host>`, a read-only end-to-end NTS check that reports the
  negotiated target, phase offset (positive when the local clock is behind the
  server), RTT, stratum and a stable phase-specific exit code. It never changes
  the clock, service, registry or configuration and never falls back to plain NTP.
- Safely preserve the Windows Time service state across install, start, stop,
  update and uninstall. The actual start type and running state are recorded
  in `HKLM` before the first takeover and restored on uninstall unless Windows
  Time was changed externally; in that case the conflict is reported and
  nothing is overwritten. A failed service start rolls Windows Time back
  only after confirming NTS Client has stopped. Older installs without a
  saved state keep a legacy fallback; repeating an uninstall does not
  re-enable an originally disabled Windows Time service.
- Optional administrator-managed `%ProgramData%\nts-client\policy.json` pins
  the service to ordered NTS-only sources with per-source trust. A valid policy
  overrides the legacy server selection, marks replies as managed, and rejects
  server changes over the pipe. An invalid or unreadable policy stops service
  startup instead of falling back to defaults. `--sync` and `--nts --set`
  refuse to change the clock while a policy file exists.
- Install and upgrade harden the data directory, `trust` directory and
  existing `policy.json` with protected ACLs (SYSTEM/Administrators full,
  `LOCAL SERVICE` and users unable to modify, delete or replace policy/CA
  files); removal of the policy restores legacy behaviour after a restart.
- Log rotation keeps one old log without requiring delete permission on the
  hardened data directory.
- Managed policies can pin a source to one private CA with `ca_file` under
  `%ProgramData%\nts-client\trust`. The filename is validated strictly, the
  CA bundle is read and validated at policy load, and only that source trusts
  it; Windows system trust and the Windows store are not used or changed.
  Missing, unreadable or malformed CA data makes the policy invalid instead of
  falling back. Sessions and cookies are never shared across trust contexts;
  changing a CA file requires a service restart.
- Add `--check-policy <id>`, a read-only check of a concrete managed policy
  source using the same host and trust anchors as the service. Absent, invalid
  or unknown policies exit with code 9 without touching the clock, service,
  registry or configuration.
- Managed policies may list multiple sources in priority order (the first is
  the configured favorite; a one-source policy is unchanged). The service
  starts at the favorite, fails over within the same search pass after two
  timed-out measurement cycles or immediately after an authentication/packet
  validation failure, and returns to a higher-priority candidate only after
  two separate valid background probe cycles. Probe samples are evidence only
  and are never applied as clock corrections, no quorum or cross-source
  averaging is used, and the favorite is never overwritten by a fallback.
- Status replies now report authenticated source selection and holdover
  without breaking older clients: optional `mode` (managed/legacy),
  `favorite_id`, `active_id`, `last_success_id`, `selection_state`
  (searching/synchronized/fallback/holdover/error), monotonic
  `last_valid_age_s` and `next_check_in_s`, `stratum`, the existing phase
  offset (`offset_ms`, positive = local clock behind server), RTT (`delay_ms`)
  and frequency correction (`freq_ppm`, positive = correction speeds the local
  clock up), plus a sanitized, bounded `switch_reason`. Unknown or
  never-measured values stay absent/`None`; age comes from a non-serialized
  monotonic timestamp so it keeps growing after an outage and is never derived
  from a corrected wall clock. Only an applied active measurement updates
  host/offset/stratum/age; probe successes and configuration attempts do not.
  New read-only `--status` prints these fields over the existing pipe without
  administrator rights or new pipe rights, prints unknown values as `unknown`
  instead of 0, reads old replies, and exits with a clear error when the
  service/pipe is unreachable. Existing status fields and tray-compatible
  state strings are unchanged.
- Retries and background probes use capped exponential backoff with jitter
  (base 64 s poll, cap 1024 s) and honour server RATE/Kiss-o'-Death cooldowns
  without a blanket poll-rate increase. When all sources are unavailable the
  service enters holdover, keeps only the calibrated frequency correction and
  does not invent a last-valid age. Stale results from old generations or
  requests are discarded, and switching sources preserves frequency while
  isolating path/phase history and sessions/cookies. Legacy single-source mode
  is unchanged.
- Reacquire time after suspend/resume and network changes: the service
  subscribes to Windows power events and IP interface/address notifications
  (falling back to normal polling if registration fails). Event callbacks only
  set a coalescing doorbell and enqueue one wake-up; event storms are bundled.
  A burst discards cached sessions/cookies and in-flight measurements via a
  new generation, clears path/phase history while keeping the calibrated
  frequency, and reconnects once. A measurement interval spanning the
  interruption is never used as drift, only post-event validated samples reach
  the discipline, and an unavailable network keeps the normal selection
  backoff. Late wake-ups no longer truncate the next measurement burst.
  Queued stops or source changes cancel the last in-flight query's result;
  the most recently saved source wins. The tray shows reconnection rather
  than stale sync status. If cancellation of a Windows notification fails on
  shutdown, its callback context remains valid until process exit.

- The tray app now displays managed NTS status compactly: configured
  favorite and active source IDs, selection state
  (searching/synchronized/fallback/holdover/error), NTS/authentication badge,
  monotonic last-valid age, phase offset, RTT, stratum, drift, next check and
  the sanitized fallback/switch reason. Green is reserved for a fresh
  synchronized authenticated measurement; fallback, holdover, error and
  searching use distinct colours and labels, and stale or unmeasured state no
  longer claims fresh authentication. Older services without the new fields
  show a limited-status note and keep the legacy host/state/offset/delay/drift
  display without inventing values. In administrator-managed mode the tray
  explains the policy lock and disables manual server selection, custom-server
  dialogs and custom/NTP probes while unmanaged users keep the existing
  picker. Long IDs, hostnames and reasons are bounded, and all status/network
  work stays on background threads.
- Keep configured server IDs in status after switching legacy sources. The
  tray warns about plain NTP based on the selected server even before its
  first reply, and never shows unauthenticated NTP synchronization in green.

## 1.0.3

- Starting with Windows now opens NTS Client quietly in the tray, as intended,
  instead of showing its window and taking focus.

## 1.0.2

- **Automatic time zone now works on desktop PCs.** The tray works out your
  time zone from your location itself, instead of relying on Windows'
  automatic time zone, which often never changes anything on PCs without
  Wi-Fi. It checks again every hour, and needs no administrator prompt.
- Shows an error under the time zone when it can't be set automatically,
  for example when location access is off.
- "What's new" opens this changelog. Before, it did nothing.
- The "Selected" time zone line is easier to read and sits closer to the dropdown.

## 1.0.1

- Added an **Automatic** option to the time zone picker.
- Shows the time zone in use under the picker.
- Added a README.

## 1.0.0

First release.

- Keeps the Windows clock in sync over NTS, as a background service.
- Tray app with the time, sync status, server picker (NTS, NTP and custom
  servers), time zone picker and Start with Windows.
- Disables the Windows Time service so the two don't fight over the clock.
- Updates from GitHub Releases, checked against GitHub's SHA-256 for each installer.
