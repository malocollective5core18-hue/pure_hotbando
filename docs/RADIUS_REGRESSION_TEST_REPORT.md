# RADIUS Regression Test Report

## Test coverage added

`tests/routerProvisionScripts.test.js` covers generated scripts against incoming-listener states `accept=no, port=3799`, `accept=yes, port=3799`, and `port=1700`, and the RouterOS default state. In every case no incoming-listener command or port guard is generated. The tests also assert that authentication/accounting remain on 1812/1813, only the HotBando-commented RADIUS entry is added/updated, duplicate owned entries are rejected, and no operator entry is broadly removed or modified.

The same test file already verifies the active WAN default-route preflight occurs before configuration changes and checks both route `active` and `disabled` flags.

## Results

- `npx jest tests/routerProvisionScripts.test.js --runInBand` — **PASS**, 1 suite, 29 tests passed, 0 failed.
- `npx jest tests/setupWizardQuickSetup.test.js --runInBand` — **PASS**, 1 suite, 3 tests passed, 0 failed.
- Combined: **2 suites passed; 32 tests passed; 0 failed; 0 skipped**.
- `routerProvisionScripts.test.js` includes the WAN default-route guard regression assertions. The tests confirm the guard precedes configuration changes and verifies route active/disabled state.

Both suites ran locally against test doubles/source generation. The setup-wizard integration suite bound a local ephemeral test server after approval to permit that test.

## Limits

These are source-level generator tests. They do not emulate RouterOS, run against RouterOS 7.19, verify live packet exchange, or prove Render deployment. No test result should be described as live-router or production evidence.
