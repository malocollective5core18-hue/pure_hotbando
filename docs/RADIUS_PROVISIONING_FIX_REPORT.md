# RADIUS Provisioning Fix Report

## Changes

- Removed the hardcoded RouterOS incoming-port-1700 preflight check from `utils/routerProvision.js`.
- Removed `/radius incoming set accept=yes`; the generated script now explicitly documents why the operator's incoming listener is preserved.
- Kept mandatory HotBando RADIUS client setup unchanged: authentication UDP 1812 and accounting UDP 1813 to FreeRADIUS over WireGuard.
- Updated the setup wizard's firewall advice to mention only UDP 1812/1813 and state that incoming RADIUS/CoA is not part of current provisioning.

## Safety and scope

No router was contacted or modified. No RADIUS secret was printed. No authentication/accounting port, FreeRADIUS listener, WireGuard peer, or Render setting was changed. The unrelated pre-existing worktree changes were preserved and excluded from this repair.

## Deployment and rollback

After review, deploy the repair commit to the intended Render service. Routers must fetch a newly generated approved configuration before the old generated script is replaced locally. Rollback by redeploying the preceding commit; this repair does not require a router setting migration because it stops issuing changes to `/radius incoming`.

## Verification boundary

Source regression tests do not constitute RouterOS import or live authentication proof. Verify on the test RB2011 / RouterOS 7.19 by importing the generated configuration, checking `/radius incoming print` remains unchanged, then confirming auth and accounting traffic separately. Do not claim production-ready RADIUS until those checks pass.
