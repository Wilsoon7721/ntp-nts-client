<p align="center">
  <img src="assets/logo.png" alt="NTS Client logo" width="128">
</p>

<h1 align="center">NTS Client</h1>

<p align="center">
  Keeps the Windows clock in sync using <b>NTS</b> (Network Time Security), so nobody on the network can fake the time.
</p>

> [!NOTE]
> **This is a low-priority project.** NTP and NTS are stable, well-established protocols, so the app isn't expected to change much. Ideas and bug reports are welcome and will be read, but may not be implemented. Feel free to fork it and implement your own features.

> [!IMPORTANT]
> The installer is not code-signed (costs about $10/mo for me), so Windows SmartScreen may warn you. Choose **More info → Run anyway** to proceed. Each release comes with a `.sha256` file if you'd like to check the download.

## Why

By default, Windows syncs its clock with plain NTP, whose replies aren't signed. Anyone between you and the time server (your Wi-Fi, your ISP, or a hijacked route) can send a fake time, and a wrong clock breaks HTTPS certificate checks, two-factor codes and file timestamps.

[NTS (RFC 8915)](https://www.rfc-editor.org/rfc/rfc8915) fixes this by allowing the client and server to agree on keys over TLS, which allows every reply from the server to be authenticated. NTS Client replaces the Windows Time service with one that speaks NTS.

## Features

- A **background service** that keeps the clock in sync. Switching servers preserves the learned clock drift but starts a fresh set of offset measurements. Managed policies can list ordered NTS sources with automatic failover and holdover.
- A **tray app** showing the time, managed NTS status (favorite/active source, selection state, last-valid age, offset, RTT, stratum, fallback reason) and settings
- **Built-in NTS servers** such as Cloudflare, Netnod, PTB, SIDN Labs, NIC.br and System76 are added by default, with plain NTP and custom servers available after a warning is displayed. Custom servers will try NTS first before falling back to NTP.
- **Time zone picker** with Windows' automatic time zone capability
- **Start with Windows** and **updates** from GitHub Releases

## Install

Download `nts-client-setup-X.Y.Z.exe` from the [latest release](https://github.com/Wilsoon7721/ntp-nts-client/releases/latest) and run it. This requires 64-bit Windows 10 or 11.

A Windows SmartScreen warning will likely show up as the installer is not code-signed. To proceed, click on **More info** and then **Run anyway**.

### What Changes After Installing

- The programs (`nts-tray.exe` and `nts-client.exe`) are installed to `C:\Program Files\nts-client` by default. Do avoid placing it in your Windows user folder as the service may not have enough permissions to run.
- Adds the **NTS Client** service which starts with Windows and runs as `LOCAL SERVICE`.
- Disables the default **Windows Time Service** (w32time) to prevent the service from clashing with the clock time. Before the first takeover it records Windows Time's actual start type and running state (including an already-disabled or missing service) in an administrator-protected `HKLM` registry value. Uninstalling restores that state, unless Windows Time was changed externally in the meantime: then it is left untouched and the conflict is reported. If starting the NTS service fails, the takeover is rolled back. Stopping the service for an update keeps Windows Time and its saved state as they are. Installs upgraded from a version without this record use a legacy fallback (set Windows Time to manual only if it is still disabled) without claiming that was its original state.
- Opens the tray app when you sign in (can be disabled in-app)
- Keeps its settings and program log in `C:\ProgramData\nts-client` (see `sync.log`)

Uninstall from **Settings → Apps**.

## Command Line Usage

`nts-client.exe` can also check servers directly:

```powershell
nts-client --status                       # read-only service/source status
nts-client --check-nts time.cloudflare.com # read-only end-to-end NTS check
nts-client --check-policy home            # check the managed policy source
nts-client time.cloudflare.com --nts      # measure the offset over NTS
nts-client nts.netnod.se --nts-ke         # show what NTS key exchange negotiates
nts-client pool.ntp.org                   # plain NTP, for comparison
```

From an administrator terminal, `--nts --set` steps the clock once and
`--sync` keeps it in sync in the foreground. Run `nts-client --help` for every option.

### Read-only NTS check

`--check-nts <host> [-t TIMEOUT_SECS]` runs the same NTS path as the service:
NTS key exchange on port 4460, then one NTS-authenticated NTP query to the
negotiated target. It never falls back to plain NTP and never changes the
clock, service, registry or configuration, so it works without administrator
rights and while Windows Time is running.

On success it prints the host, negotiated target, phase, phase offset, RTT and
stratum. The phase offset is positive when this machine's clock is **behind**
the server (and negative when it is ahead); RTT is the NTP round-trip delay.
Keys, cookies, raw packets and certificate contents are not printed.

Failures distinguish the phase and use stable exit codes:

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 2 | Usage or argument error |
| 3 | DNS resolution failed |
| 4 | TCP/TLS connection or handshake failed |
| 5 | NTS key exchange failed |
| 6 | UDP send/receive failed or timed out |
| 7 | NTS authentication failed (Unique ID, authenticator, AEAD, NAK) |
| 8 | NTP packet validation failed (decode, mode, stratum, leap, timestamp) |
| 9 | Policy/CA configuration error for `--check-policy` (absent, invalid or unknown ID) |

`--check-policy <id> [-t TIMEOUT_SECS]` runs the same read-only check for the
source with that exact ID in the administrator-managed policy. It uses the
host and trust anchors (Windows system trust or the source's `ca_file`) that
the service derives from the same file, so a private CA is checked exactly as
the service uses it. If `policy.json` is absent, invalid, or has no such ID,
the command prints the configuration error and exits with code 9 without any
network check, clock change, fallback to plain NTP, or service/config change.
`--check-nts` keeps using Windows system trust only.

### Service and source status

`--status` is read-only: it asks the running service for its current state
over the existing local named pipe and never changes the clock, service,
registry or configuration. It works without administrator rights and adds no
pipe rights. It prints:

- **Mode**: `managed` (policy.json controls the source) or `legacy`
  (`config.json`), consistent with the reply's `managed` flag.
- **Favorite**, **active** and **last successful** source IDs. `active` is
  the source whose validated measurement reached the clock discipline,
  never the last probe, NTS-KE, TLS or configuration attempt. This does not
  mean the clock was stepped: see **Correction state** below.
- **Selection state**: `searching`, `synchronized`, `fallback`, `holdover` or
  `error`.
- **Correction state**: `synchronized`, `measuring`,
  `pending-large-correction`, `manual-needed` or `holdover`, independent of
  source selection so a large unconfirmed offset is never reported as synced.
- **Last valid age** in seconds (monotonic, not derived from the wall clock,
  so it keeps growing during an outage; absent before the first valid
  measurement).
- **Phase offset** in milliseconds, positive when the local clock is behind
  the server; **RTT** in milliseconds (NTP round-trip delay).
- **Stratum** of the last applied sample.
- **Frequency correction** in ppm, positive when the correction speeds the
  local clock up.
- **Last switch reason** (for example `timeout-failover`,
  `authentication-failover`, `higher-priority-recovered`,
  `all-sources-unavailable`) and **next check in** seconds from the monotonic
  deadline.

Never-measured or unknown values print as `unknown`, never as a fabricated
zero. Unknown/never-measured fields are also absent (`None`) in the pipe JSON,
so older replies load cleanly and older trays ignore the new fields. Reasons
shown in status are sanitized and length-bounded.

Exit codes: `0` report printed (an older service without the new status fields
is still reported, with unknown fields and a note), `1` service/pipe
unreachable or reply unreadable, `2` usage error. `--status` cannot be
combined with other modes or a server argument.

### Tray app status and managed mode

The tray status card is compact and only presents what the service actually
reported. For a service with the structured status fields it shows the
configured favorite and active source IDs, the NTS/authentication badge, the
selection state, the monotonic last-valid age, phase offset, RTT, stratum,
frequency correction, next check and the sanitized fallback/switch reason.
Unknown or never-measured values show as `—`, never as `0`.

- Green is used only for `synchronized` with a fresh applied authenticated
  measurement. TLS, NTS configuration, a keystroke-free key exchange or a
  configured server never make the card green on their own. A measurement
  older than three default poll intervals (192 s) is shown as stale with the
  authentication badge reduced to "last valid … ago".
- `fallback` uses the warning colour and displays the sanitized reason (for
  example authentication failure or timeout on the preferred source);
  `holdover`, `error` and `searching` have distinct colours and labels.
  Holdover never claims fresh authentication and keeps showing the age of the
  last valid measurement.
- **Older service without the new fields:** the tray shows a "Limited status
  from an older service" note and keeps the previous host/state/offset/delay/
  drift view plus "Last checked". It does not invent favorite, active, age,
  stratum or selection values.
- **Service unreachable or stopped:** the existing connection/SCM states
  remain separate from old-service and selection states, with the existing
  start/install actions.
- **Administrator-managed policy:** when the reply carries `managed: true` or
  `mode: "managed"`, the server picker is replaced by an explanation of the
  administrator lock. Manual server selection, the custom-server dialog and
  custom/NTP probes are disabled in the tray (the service still rejects
  `SetServer`/`SetCustom` independently). A dialog opened before the lock
  arrives is closed, and no policy-editing UI is provided. Unmanaged users keep
  the existing picker, warnings and custom-server probe.
- Status polling and custom probes stay on background threads; the UI thread
  performs no network requests or blocking named-pipe calls. Long source IDs,
  hostnames and reasons are truncated with an ellipsis so they cannot overflow
  at high DPI or narrow window widths.

## Administrator-Managed Policy

Administrators can pin the service to one or more ordered NTS-only sources with
`C:\ProgramData\nts-client\policy.json`. The file is optional and read by the
service at startup, by `--start`, and by the read-only `--check-policy`
command; it is never edited by the tray, the service, or the named-pipe API.

```json
{
  "version": 1,
  "sources": [
    { "id": "home", "host": "192.0.2.10", "ca_file": "home-root.pem" },
    { "id": "travel-a", "host": "nts-a.example.org" },
    { "id": "travel-b", "host": "nts-b.example.org" }
  ]
}
```

- `version` must be `1`. `sources` must contain at least one entry. **Order is
  priority:** the first entry is the configured favorite, later entries are
  fallbacks only. `id` is a short, stable ASCII identifier (letters, digits,
  `-`, `_`, at most 32 characters), and `host` is a DNS name or IPv4/IPv6
  literal without URL scheme, path, port, brackets or whitespace. Unknown
  fields, duplicate IDs/targets (case-insensitive), empty lists, other
  versions, and files over 64 KiB are rejected. A one-source policy behaves
  exactly like before.
- Without `ca_file`, the source uses Windows system trust exactly as before.
  With `ca_file`, **only that CA bundle** authenticates this source's NTS-KE
  server. The Windows certificate store is neither consulted nor modified, and
  every other source keeps its own trust context. TLS identity is still the
  configured `host`; an IP literal requires a matching IP SAN in the server
  certificate.
- `ca_file` is a bare filename directly under
  `C:\ProgramData\nts-client\trust` (for example `home-root.pem`), never a
  path. Absolute, UNC, drive/device, ADS (`:`), separator, `..`, leading or
  trailing dot/space, control-character and Windows reserved device names are
  rejected, as are reparse points/symlinks for the trust directory or file.
  The directory must exist and the resolved file must stay directly inside it.
- CA contents are read and validated when `policy.json` is loaded, before any
  network connection: missing, unreadable, directory, empty, oversized (over
  256 KiB), malformed PEM/DER, unsupported PEM blocks or data without a valid
  X.509 certificate make the policy `Invalid`. There is no silent fallback to
  system trust. PEM `CERTIFICATE` blocks and a single raw DER certificate are
  accepted; private keys are never read or logged. Certificate contents are
  not written to status or logs.
- After changing a CA file (or `policy.json`), restart the service; the policy
  and CA are only read at service startup and by `--start`/`--check-policy`.
  A runtime certificate error (for example an expired server certificate)
  affects only the source using that trust context.
- **Valid policy:** the service uses the ordered sources, ignores
  `config.json` for the active source, reports `managed: true` over the pipe
  (the service ID is the configured favorite's policy `id`), and rejects
  `SetServer` and `SetCustom` regardless of `accept_unauthenticated` or client
  admin rights. Change the file as an administrator and restart the service to
  apply it.
- **Invalid or unreadable policy:** the service does not start and does not
  fall back to legacy defaults or correct the clock. `--start` fails with the
  reason, the installer shows it, and the reason is written to `sync.log`.
- **Removing the policy** and restarting the service restores normal legacy
  `config.json` behaviour.
- While `policy.json` exists (valid or invalid), the clock-changing CLI
  commands `--sync` and `--nts --set` refuse to run. Read-only `--nts` and
  `--nts-ke` queries remain available.

### Source Selection, Failover and Recovery

With multiple policy sources the service starts at the favorite (first entry)
and searches in priority order within the same pass:

- Only an authenticated, protocol-valid UDP time sample counts as a
  measurement. A successful NTS-KE handshake, TCP connection or cookie stash
  is not evidence and never reaches the clock discipline.
- A timeout or unreachable source gets two failed measurement cycles before
  the service moves on. The first timeout retries after about 4 s (bounded
  jitter), not an extra full 64 s poll; the second failure switches to the next
  allowed candidate immediately in the same search pass. Authentication or
  packet-validation failures discard the cycle immediately and try the next
  candidate. No quorum or cross-source averaging is used.
- If every candidate is unavailable, the service enters holdover: it keeps the
  calibrated frequency correction, drops any old phase correction, and does
  not claim a last-valid age if it has never synchronized.
- Retries use capped exponential backoff with ±20 % jitter (base one 64 s
  poll, cap 1024 s, RFC 5905's maximum poll interval). A server `RATE` or other
  Kiss-o'-Death reply cools that candidate down for at least twice the poll
  interval (128 s by default, capped at 1024 s). The normal poll rate is never
  increased as a blanket policy.
- While running on a fallback, higher-priority candidates are probed in the
  background without blocking the active source, with bounded backoff. The
  service returns to a higher-priority candidate only after two separate valid
  probe cycles; probe samples are selection evidence only and are never applied
  as clock corrections. The fresh active measurement after the switch is the
  one applied to the discipline.
- Stale or late results are discarded using the configuration/network
  generation, request id and candidate identity. A source switch keeps the
  learned frequency but clears path/phase history via the same discipline
  isolation as manual server switches; sessions and cookies are never shared
  across source identities or trust contexts.
- The configured favorite is never overwritten by a fallback, and a fallback
  choice is never saved into `config.json` or `policy.json`.
- Legacy mode (no policy) still uses a single configured server with the
  existing behaviour: no failover, normal poll retry and holdover.

### Clock Corrections and Step Safety

The discipline keeps its existing tuning unless a measured trace shows a
benefit: default poll 64 s (minimum 16 s), loop time constant `4 * poll`,
slew limit 500 ppm, frequency window 16 points, and the 128 ms step threshold
are unchanged. Offsets up to 128 ms are corrected gently by slewing.

- **Large corrections require confirmation.** An offset above 128 ms is not
  applied immediately. The service waits for three consecutive, consistent
  measurements of the same source (each within 64 ms of the
  first pending value). Until then the state is `Pending large correction` /
  `pending-large-correction`, the clock is neither stepped nor slewed by the
  large offset, and only the calibrated frequency correction (if any) is
  applied. A single outlier, an inconsistent measurement, a holdover, a
  source change or a suspend/resume interruption resets the pending streak.
- **Bounded automatic steps.** Once confirmed, one step corrects the offset.
  Steps work in both directions: a positive offset (local clock behind)
  advances the clock; a negative offset moves it backward. Running
  applications, timers and logs can observe a wall-clock jump, which is why
  single outliers never trigger one and large steps are deferred.
- **Manual correction hint.** Offsets beyond ±1 hour are treated as a grossly
  wrong clock: the service never steps automatically, reports
  `Manual correction needed` / `manual-needed` (tray shows a warning) and logs
  a hint to set the clock manually (for example via Windows date/time
  settings). After manual correction, the service keeps the calibrated
  frequency but starts a fresh drift measurement window.
- **Frequency isolation.** Suspend/resume, network changes and source changes
  keep the calibrated frequency but drop path/phase history, so intervals
  spanning those boundaries are never inferred as drift. Holdover applies the
  calibrated frequency only, with no phase continuation; the stop/Ctrl+C
  `RateGuard` still resets the rate.
- **Authentication follows the configured protocol.** NTS sources require
  authenticated measurements and never fall back to plain NTP. An explicitly
  selected legacy plain-NTP source uses the same step limits and confirmation
  rules, but its measurements are **not authenticated**. Repeated agreement
  cannot protect against forged replies.

### Sleep/Resume and Network Changes

The service subscribes to Windows power events (suspend/resume) and IP
interface/address change notifications. Callbacks only record a coalesced
flag and wake the sync loop once per burst; all draining, invalidation and
reconnection happen in the sync loop itself.

- On suspend, resume or a network change, cached sessions and NTS cookies are
  discarded, in-flight measurements are invalidated via a new generation
  (their results can never reach the clock discipline), and DNS/KE and the
  network path are resolved again on the next connection.
- The discipline clears its path/phase history across the interruption but
  keeps the calibrated oscillator frequency; a measurement interval spanning
  suspend/resume or a path change is never interpreted as drift. The applied
  rate becomes frequency-only until fresh post-event samples arrive. While
  reconnecting, the tray shows `Connecting` rather than the old clock state.
- The service reconnects once per coalesced burst. If the network is still
  unavailable, the normal selection retry/backoff applies (no unbounded
  KE/measurement burst and no blanket poll-rate increase). Only post-event
  validated samples are applied; legacy single-source behaviour and managed
  failover/recovery remain unchanged.
- If IP change notifications cannot be registered, the failure is logged and
  regular polling continues without them. Registrations are cancelled and
  synchronized with in-flight callbacks before the sync loop shuts down.

On new installs and upgrades, the installer's `--install` step applies
protected Windows ACLs to the data directory, `trust`, and an existing
`policy.json`: SYSTEM and Administrators have full control (and ownership when
elevated), `LOCAL SERVICE` and interactive users get read-only access to the
directory and policy/CA files and cannot create, modify, delete, or replace
them, and the parent grants no delete-child right. Pre-created directories and
service files are hardened too, but a pre-existing `policy.json` or CA file
owned by any account other than SYSTEM, Administrators or the installing
account is refused instead of adopted; the service and `--check-policy` apply
the same owner check when loading. The installer pre-creates `config.json`, `sync.log`
and `sync.log.old` with explicit writable ACLs for `LOCAL SERVICE` (write and
append, no delete), so legacy settings and log rotation keep working without
granting blanket write in the data directory. Local administrators and SYSTEM
remain trusted; this is not a defence against a compromised administrator
account.

## Security

- Plain NTP needs explicit consent in the tray. Custom servers can only be set from an **administrator account**.
- The tray talks to the service over a local named pipe that remote machines can't access.
- NTS certificates are checked against Windows' own certificate store, or for
  a managed source with `ca_file`, only against that validated private CA.
- An administrator-managed policy locks the active source and disables manual selection and clock-changing CLI commands.
- Updates are only installed if the download matches the SHA-256 that GitHub records for the release file

## Building

Requires Windows and stable Rust.

```powershell
cargo build --release
cargo test
```

`scripts\release.ps1` builds the installer, and needs [Inno Setup 6](https://jrsoftware.org/isdl.php) and `cargo install --locked --features cli cargo-about`. Local builds don't update themselves.

## License

[MIT](LICENSE)
