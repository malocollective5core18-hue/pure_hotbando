# MikroTik Script Inventory

Source reviewed at base commit `c8d8085ebcf8bf999622fd377d24a8c45545f93b` plus the local working-branch changes.

| Step / script | Source and delivery | Trigger / destination | Safety and compatibility evidence | Installed state |
|---|---|---|---|---|
| Preparation | `utils/routerProvision.js:generatePreparationScript`; admin Step 1 | Operator runs on target router; temporary response file is removed | Read-only router identity capture plus TLS trust, Dar es Salaam timezone, conditional NTP additions, waits for NTP sync, HTTPS `check-certificate=yes`; no HotSpot/WG changes in this step | Router-reported prep success was supplied earlier; current installed script hash not available |
| Registration | `generateRegistrationScript` | Operator runs Step 2; POST `/api/zero-touch/register` | Rechecks physical serial; HTTPS validation; imports only server-verified response | User previously supplied a successful registration marker; current state not reread |
| Pending poll and heartbeat | `generateWaitScript` | `hotbando-poll` and `hotbando-heartbeat`, every two minutes | Ownership comments/version, duplicate scheduler guard, authenticated body-only POST, TLS validation, pending marker not imported | Operator reported one scheduler of each name; comment/source/enabled/last-run not inspected |
| Full HotSpot/WireGuard config | `generateProvisionScript` | Downloaded by authenticated poll after approval; RouterOS imports response | RouterOS 7 guard, WAN default-route preflight, ownership preflight, managed-resource reconciliation, required-write failure handling, CA trust before HTTPS, hotspot login redirect | **NOT VERIFIED**. Operator snapshot showed zero HotSpot server/gateway/DHCP/bridge-port/login-file objects |
| Completion heartbeat | Embedded in full script | Added after configuration commands; sends `setup_complete=1` | Backend promotes only after fresh server-observed WireGuard handshake | Current script and heartbeat not inspected on router |
| Watchdog | Embedded in full provisioning script | `hotbando-watchdog` scheduler every two minutes | HotBando ownership comment and stable name | Presence/content/last-run not provided |
| Captive portal asset | Generated HTML by `generateProvisionScript`; RouterOS path `hotspot/login.html` | RouterOS HotSpot `html-directory=hotspot` redirects to `PUBLIC_BASE_URL/hotspot` with router/MAC/IP parameters | Uses configured app hostname, certificate-verified API bootstrap | User snapshot reported missing file; content/checksum not verified |
| Remote repair | `routes/zeroTouch.js` repair queue/token API | Authenticated router heartbeat starts background delivery; token is POST body | Short-lived bearer, staged `.rsc`/`.applying` state, retry/failure status | No current repair file or installed content checked |

## NTP / timezone and RouterOS 7.19 target

Preparation uses `/system clock set time-zone-autodetect=no time-zone-name=Africa/Dar_es_Salaam`; adds `time.cloudflare.com` and `time.google.com` only if absent, enables the NTP client, and waits for synchronization. It does not issue `primary-ntp` or `secondary-ntp`. The current router's `pool.ntp.org` entry is not removed by those source commands. The user says the current clock/NTP are already correct; no NTP change was executed.

The generated config is gated on RouterOS 7+, includes legacy `/interface wireless` detection as well as RouterOS 7 `/interface wifi` handling, and its automated tests cover script structure. RB2011UiAS-2HnD (mipsbe), RouterOS 7.19 Stable is a stated compatibility target, but no RouterOS emulator/parser or fresh physical import was run. Compatibility beyond this model/version is not inferred.

## Gaps

- No end-to-end digest is persisted and compared between generated full configuration and installed router script state.
- Scheduler counts prove names exist only, not comments, source, enabled state, last-run success, or correct API response.
- RouterOS does not expose a repository file for each embedded poll/heartbeat/watchdog block; these are scheduler source bodies. Exact installed bodies remain unverified.
- See [MIKROTIK_INSTALLED_FILE_MANIFEST.md](./MIKROTIK_INSTALLED_FILE_MANIFEST.md).
