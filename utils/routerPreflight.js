'use strict';

const crypto = require('crypto');

/**
 * RouterOS 7 read-only readiness checks. The only supported mutation is
 * enabling the built-in CA anchors, and only when the caller explicitly
 * opts into repair. The script never receives registration or router secrets.
 */
function generateRouterPreflightScript({ baseUrl, allowCaRepair = false, reportToBackend = false, errorId = `HB-PF-${crypto.randomUUID()}` } = {}) {
    const target = new URL(baseUrl || process.env.PUBLIC_BASE_URL || process.env.APP_URL || 'https://pure-hotbando.onrender.com');
    if (target.protocol !== 'https:') throw new Error('Router preflight requires an HTTPS backend URL');
    const hostname = target.hostname;
    const repair = allowCaRepair === true;
    return `# HOTBANDO ROUTER PREFLIGHT V1
# Diagnostic ID: ${errorId}
# Mode: ${repair ? 'AUTHORIZED CA-TRUST REPAIR' : 'READ-ONLY'}
# No registration tokens, passwords, or WireGuard keys are included.
:global hbPreflightFailed false
:global hbPreflightCheck ""
:local hbPfRouterOSState "failed"
:local hbPfSerialState "failed"
:local hbPfStorageState "not-tested"
:local hbPfRouteState "not-tested"
:local hbPfDnsState "not-tested"
:local hbPfInternetState "not-tested"
:local hbPfCaReportState "not-tested"
:local hbPfHttpsState "not-tested"
:put "HOTBANDO PREFLIGHT: starting"
:put ("Diagnostic ID: ${errorId}")

:local hbPfIdentity [/system identity get name]
:local hbPfSerial ""
:local hbPfModel "unknown"
:local hbPfVersion [/system resource get version]
:local hbPfUptime [/system resource get uptime]
:local hbPfFreeSpace [/system resource get free-hdd-space]
:do { :set hbPfSerial [/system routerboard get serial-number] } on-error={}
:do { :set hbPfModel [/system resource get board-name] } on-error={}
:put ("Identity: " . $hbPfIdentity)
:put ("Serial: " . $hbPfSerial)
:put ("Model: " . $hbPfModel)
:put ("RouterOS: " . $hbPfVersion)
:put ("Uptime: " . $hbPfUptime)

:if ([:len $hbPfSerial] = 0) do={ :set hbPreflightFailed true; :set hbPreflightCheck "physical serial unavailable"; :put "FAILED: physical serial unavailable" } else={ :set hbPfSerialState "pass" }
:local hbPfIsV7 false
:if ([:typeof [:find $hbPfVersion "7."]] != "nil") do={ :set hbPfIsV7 true }
:if (!$hbPfIsV7) do={ :set hbPreflightFailed true; :set hbPreflightCheck "RouterOS 7.x required"; :put "FAILED: RouterOS 7.x required" } else={ :set hbPfRouterOSState "pass"; :put "PASS: RouterOS 7.x" }

:local hbDate [/system clock get date]
:local hbTime [/system clock get time]
:put ("Clock: " . $hbDate . " " . $hbTime . " (check that this matches local time)")
:if ([:len $hbPfFreeSpace] = 0) do={ :set hbPreflightFailed true; :set hbPreflightCheck "storage status unavailable"; :put "FAILED: storage status unavailable" } else={ :set hbPfStorageState "pass"; :put ("Storage free: " . $hbPfFreeSpace) }

:local hbDefaultRoutes [/ip route find where dst-address="0.0.0.0/0"]
:local hbActiveRoutes [/ip route find where dst-address="0.0.0.0/0" and disabled=no and active=yes]
:if ([:len $hbDefaultRoutes] = 0) do={ :set hbPreflightFailed true; :set hbPreflightCheck "no default route"; :put "FAILED: no default route" } else={
  :if ([:len $hbActiveRoutes] = 0) do={ :set hbPreflightFailed true; :set hbPreflightCheck "default route inactive"; :put "FAILED: default route exists but is inactive" } else={ :set hbPfRouteState "pass"; :put "PASS: active default route exists" }
}

:local hbPfDns ""
:do { :set hbPfDns [:resolve "${hostname}"] } on-error={ :set hbPreflightFailed true; :set hbPreflightCheck "DNS resolution failed" }
:if ([:len $hbPfDns] > 0) do={ :set hbPfDnsState "pass"; :put ("PASS: DNS resolved ${hostname} to " . $hbPfDns) } else={ :set hbPfDnsState "failed"; :put "FAILED: DNS resolution failed" }
:local hbPfPing 0
:do { :set hbPfPing [/ping address=1.1.1.1 count=2] } on-error={}
:if ($hbPfPing > 0) do={ :set hbPfInternetState "pass"; :put "PASS: external IP connectivity" } else={ :set hbPfInternetState "failed"; :set hbPreflightFailed true; :set hbPreflightCheck "external IP connectivity failed"; :put "FAILED: external IP connectivity" }

:local hbCaState "unavailable"
:local hbCaReadable true
:do { :set hbCaState [/certificate/settings get builtin-trust-anchors] } on-error={ :set hbCaReadable false }
:if (!$hbCaReadable) do={ :set hbPfCaReportState "failed"; :set hbPreflightFailed true; :set hbPreflightCheck "built-in CA trust property unavailable"; :put "FAILED: cannot read built-in CA trust setting" } else={
  :if ($hbCaState != "trusted") do={
    :set hbPfCaReportState "failed"
    :put ("WARNING: built-in CA trust is " . $hbCaState)
    ${repair ? `:if (!$hbPfIsV7) do={ :set hbPreflightFailed true; :set hbPreflightCheck "CA repair unsupported on this RouterOS version" } else={
      :do { /certificate/settings/set builtin-trust-anchors=trusted } on-error={ :set hbPreflightFailed true; :set hbPreflightCheck "CA trust repair command failed" }
      :do { :set hbCaState [/certificate/settings get builtin-trust-anchors] } on-error={ :set hbCaState "unavailable" }
      :if ($hbCaState = "trusted") do={ :set hbPfCaReportState "pass"; :put "PASS: built-in CA trust repair applied and verified" } else={ :set hbPfCaReportState "failed"; :set hbPreflightFailed true; :set hbPreflightCheck "CA trust repair verification failed"; :put "FAILED: CA trust repair was not verified" }
    }` : `:set hbPreflightFailed true; :set hbPreflightCheck "built-in CA trust is not enabled"`}
  } else={ :set hbPfCaReportState "pass"; :put "PASS: built-in CA trust is enabled" }
}

:local hbHttpsOk false
:do { /tool fetch url="https://${hostname}/health" mode=https check-certificate=yes output=none; :set hbHttpsOk true } on-error={ :set hbHttpsOk false }
:if ($hbHttpsOk) do={ :set hbPfHttpsState "pass"; :put "PASS: HTTPS certificate verification and backend health request" } else={ :set hbPfHttpsState "failed"; :set hbPreflightFailed true; :set hbPreflightCheck "verified HTTPS health request failed"; :put "FAILED: HTTPS certificate verification or backend health request failed" }

${reportToBackend ? `# Record this result after the HTTPS check. The secret is sent only in the verified HTTPS POST and is never printed.
:if ($hbHttpsOk) do={
  :local hbPfStatus "failed"
  :if (!$hbPreflightFailed) do={ :set hbPfStatus "pass" }
  :local hbPfReportOk false
  :local hbPfChecksSummary ("serial=" . $hbPfSerialState . ";routeros=" . $hbPfRouterOSState . ";storage=" . $hbPfStorageState . ";route=" . $hbPfRouteState . ";dns=" . $hbPfDnsState . ";internet=" . $hbPfInternetState . ";ca_trust=" . $hbPfCaReportState . ";https=" . $hbPfHttpsState . ";clock=warning")
  :do {
    /tool fetch url="${target.origin}/api/zero-touch/preflight" http-method=post http-header-field="Content-Type:application/x-www-form-urlencoded" http-data=("secret=" . [:convert $hotbandoSecret to=url] . "&diagnostic_id=${errorId}&status=" . $hbPfStatus . "&serial=" . [:convert $hbPfSerial to=url] . "&identity=" . [:convert $hbPfIdentity to=url] . "&model=" . [:convert $hbPfModel to=url] . "&routeros_version=" . [:convert $hbPfVersion to=url] . "&failed_check=" . [:convert $hbPreflightCheck to=url] . "&checks_summary=" . [:convert $hbPfChecksSummary to=url]) mode=https check-certificate=yes output=none
    :set hbPfReportOk true
  } on-error={ :set hbPfReportOk false }
  :if ($hbPfReportOk) do={ :put "PASS: diagnostic report saved" } else={ :put "WARNING: diagnostic report could not be saved" }
}` : ''}

:if ($hbPreflightFailed) do={
  :put "HOTBANDO PREFLIGHT: FAILED"
  :put ("Failed check: " . $hbPreflightCheck)
  :put "Keep the router unchanged and resolve the failed check before setup."
  :error "HOTBANDO PREFLIGHT FAILED (${errorId})"
} else={ :put "HOTBANDO PREFLIGHT: PASS" }
`;
}

module.exports = { generateRouterPreflightScript };
