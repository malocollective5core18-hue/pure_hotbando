# Error Tracing and Failure Analysis Guide

## Purpose

Use this guide when investigating a bug, production incident, failed user journey, or suspected mismatch between the product and its code. The goal is to identify the exact failing boundary, establish what happened before and after it, connect related logs with a safe request or job identifier, and prove whether the reported user behavior works.

This practice is commonly called **end-to-end error tracing** or **request tracing with correlation IDs**. It combines structured logging, error propagation, observability, and evidence-based debugging. An error code identifies a kind of failure; a correlation/request ID connects all records for one request or operation. They are different things and should not be confused.

## Project map

HotBando is an Express application with a Vue frontend, MySQL persistence, Redis/session infrastructure, and integrations such as MikroTik, FreeRADIUS, ClickPesa, and WireGuard. A user-visible operation may cross several of these boundaries.

When tracing, locate the actual path through the repository rather than assuming every feature follows one pattern:

- `frontend/src/` — Vue views, components, stores, and browser API calls.
- `frontend/src/router/` — user-facing routes and route guards.
- `index.js` — Express setup, middleware order, route mounting, not-found handling, and final error handling.
- `routes/` — HTTP route definitions and route-level handling.
- `controllers/` — request orchestration and response construction.
- `middleware/` — authentication, authorization, validation, sessions, and other request boundaries.
- `utils/`, `models/`, and `services/` where present — shared logic and external or persistence operations. Follow imports to find the real implementation.
- `database/` — schema and migrations; verify the active schema assumptions against these files.
- `tests/` — existing automated evidence for behavior and regression coverage.
- `scripts/`, scheduled tasks, and event/webhook handlers — asynchronous paths that do not begin with a browser request.

These are navigation hints, not a guarantee that every feature uses all layers or that every module is named consistently. Confirm the mounted route, call chain, and runtime path.

## Core tracing rules

1. **Start with the user-observable symptom.** Record the action, account/role, page or API, approximate time and timezone, expected result, actual result, and whether it is repeatable. Do not begin by guessing a cause.
2. **Reconstruct the path end to end.** Trace UI event → frontend API call → Express middleware → mounted route → handler/controller → database or external service → response → UI state. For jobs and webhooks, trace the trigger, queue/scheduler/provider event, handler, persistence, and eventual user-visible outcome.
3. **Mark the boundaries and order.** For each step, state what must be true before it, what it does, what it changes, what success looks like after it, and what failure looks like. This exposes ordering bugs, partial completion, stale state, retries, and inconsistent reads.
4. **Find the first incorrect fact.** Compare expected and observed values at each boundary. The first point where reality diverges is the failure location; later errors may be consequences.
5. **Follow the error instead of hiding it.** Check every `catch`, callback, promise, event handler, transaction, and response. Determine whether an error is propagated, translated into a safe response, swallowed, logged and continued, or retried. Confirm that a failure cannot be reported as success after a required side effect failed.
6. **Separate cause from evidence.** Distinguish source-code findings, logs, database/provider records, automated tests, and live user observations. Do not claim that code was deployed or that a user journey works based only on reading source.
7. **Keep investigation safe.** Never deliberately break production, insert test failures into live flows, expose secrets, or replay payment/router actions without a safe, authorized environment. Reproduce with a focused test, local fixture, staging environment, or read-only evidence when possible.

## Error identifiers and context

For an incident, capture or add these fields where the application supports them:

- **Correlation ID / request ID:** unique for one inbound request and passed to downstream calls and logs. For asynchronous work, persist a job/operation ID and the originating correlation ID when available.
- **Error code:** stable, searchable identifier for a known failure class, such as `PAYMENT_FULFILLMENT_FAILED`. Do not use a changing message or stack trace as the code.
- **Operation and boundary:** concise name such as `payment.confirm` or `router.provision`; include the component that emitted the record.
- **Time:** timestamp with timezone or UTC, plus duration where useful.
- **Outcome and state:** HTTP status or job outcome; relevant before/after state, transaction/attempt number, and whether side effects committed.
- **Safe actor and entity references:** user/role and relevant record IDs only where authorized and useful; avoid unnecessary personal data.
- **Cause details:** sanitized error name/code, stack in protected server logs, and upstream status/code. Preserve causal chains when wrapping errors.

An ID is only useful if it is generated once, survives the whole operation, appears in each related log, and can be safely returned to the caller for support lookup. Do not trust arbitrary client-provided IDs without validation; if accepting one, record it separately from the server-generated ID. Never include passwords, tokens, cookies, payment credentials, router secrets, full sensitive request bodies, or raw provider payloads in logs. Follow existing redaction helpers and extend them carefully if a new safe logging need is identified.

**Current-code caution:** `index.js` contains a global request logger and a final Express error handler, and `utils/logRedaction.js` redacts selected sensitive fields. On the reliability working branch, `middleware/requestContext.js` creates a server-owned request ID for every HTTP request, exposes it as `X-Request-ID`, and includes it in global request logs and unhandled-error responses. The generic error middleware uses `HB-API-UNHANDLED`; route-local handlers may not include an error code in the body, though their response still has the request ID header. This ID is not propagated consistently into background jobs, ClickPesa/RADIUS/RouterOS operations, or every downstream log. Verify the active branch and code before relying on it; do not claim end-to-end distributed tracing is complete.

The RADIUS accounting boundary on the reliability working branch uses `HB-RADIUS-ACCOUNTING-001` for persistence failures and uses the NAS/session identifiers to investigate accounting packets. The shared guide `docs/SYSTEM_ARCHITECTURE.md` and `docs/END_TO_END_FLOWS.md` describe what those changes cover and what remains unverified.

## Investigation procedure

### 1. Define the exact journey

Write a short scenario in user terms:

> As [role], when I [action] from [page/device], I expect [visible result and durable effect]. Instead, [observed result] at [time].

Include preconditions such as authentication, permissions, router connectivity, payment status, existing records, and browser/network conditions only when relevant. Identify what would prove success to the user and what durable state should result.

### 2. Map the implementation

Search for the visible text, route, API URL, event name, or domain operation. Follow references in both directions: frontend caller to backend handler, then handler to persistence/integrations and response consumer. Check middleware ordering in `index.js`, route mounting, role checks, schema/migrations, and configuration. For asynchronous work, find the actual scheduler, webhook registration, event listener, retry path, and status reader.

Record a compact chain with file and symbol names, for example:

`Vue action → API client URL → Express mount → route/guard → controller → transaction/provider call → response/status refresh`

Do not infer the live behavior from an unmounted route, stale frontend build, unused controller, or a test mock without checking which code is actually active.

### 3. Establish a timeline and state transitions

For each boundary, capture:

| Step | Expected precondition | Action | Expected postcondition | Evidence |
| --- | --- | --- | --- | --- |
| User/client | What the user or browser has | Request/event sent | Correct request and visible feedback | UI, network record, reproduction |
| Server | Authenticated and validated input | Route and business logic | Correct status/body and operation outcome | Logs, handler, focused test |
| Persistence | Known initial record state | Read/write/transaction | Consistent committed state | Schema, query, safe DB evidence |
| Integration/job | Valid upstream or queued work | Call, callback, retry | Recorded completion or explicit pending/failure state | Sanitized provider/job evidence |
| User refresh | Result available | Reload/poll/navigation | User sees accurate final state | UI behavior and API response |

Use actual timestamps and IDs when available. For payment, provisioning, or other multi-step actions, distinguish `started`, `accepted/pending`, `committed`, `fulfilled`, and `failed`; a successful HTTP response alone may not prove the promised user outcome.

### 4. Locate and classify the failure

Classify the earliest divergence, for example: client validation/state, routing or middleware, authentication/authorization, business rule, database/schema/transaction, external dependency, asynchronous timing/retry, response mapping, or stale UI/cache. Check for:

- errors caught without a response or rethrow;
- responses sent before asynchronous work finishes;
- duplicate requests, webhook redelivery, or retries without idempotency;
- mismatched identifiers, units, enum values, or timezone assumptions;
- writes split across transactions or external side effects that cannot roll back;
- a successful backend mutation followed by a failed refresh, or the reverse;
- environment/configuration differences and code that is not mounted or deployed.

State the root cause as a falsifiable sentence: “At boundary X, condition Y is false because evidence Z; this causes symptom W.” If evidence is incomplete, list what is known and the single next observation that would distinguish the likely causes.

### 5. Verify the repair and user behavior

Use the narrowest useful proof, expanding only as needed:

- A focused unit or integration test for the failing rule and relevant error path.
- A regression test for the original sequence, including the precondition and postcondition.
- A safe end-to-end journey through the real route and response mapping, with external systems controlled or staged as appropriate.
- A read-only check of persisted state and logs using the same operation/correlation ID.
- A browser-level check that the intended user sees the right success, pending, or actionable failure state.

Test both success and meaningful failure/retry cases when the flow has them. Avoid asserting only an HTTP 200 or a rendered page: verify durable state, idempotency where relevant, and the user-visible final result. Report exactly what was run, what passed or failed, and what remains unverified. Do not say “fixed,” “production working,” or “fully verified” without evidence matching that claim.

## Reporting template

Use this concise structure in a bug report or code change summary:

```text
Symptom:
User journey and expected result:
Observed result and time:
Correlation/request/job ID (if available):
Affected route or operation:
Call chain:
Timeline (before → action → after):
Earliest incorrect boundary:
Root cause and evidence:
User/data impact and partial side effects:
Change made (if any):
Verification performed and result:
Remaining uncertainty:
```

If there is no correlation ID, say so and use a narrow time window plus safe request/job/entity references to correlate available evidence. Do not invent an ID or present a proposed error code as one already implemented.

## Adding tracing instrumentation

When asked to improve tracing, first identify current logger, middleware order, response conventions, redaction, background-job model, and existing tests. Then make the smallest consistent change that:

1. creates or validates a server-side correlation ID early enough to cover the request;
2. attaches it to request context and structured logs without logging secrets;
3. propagates it across owned downstream calls and asynchronous jobs where supported;
4. returns a safe reference to clients on errors (and consistently on requests if the API contract calls for it);
5. assigns stable error codes at the layer that understands the failure, while preserving the original cause for protected logs;
6. keeps user-facing messages safe and actionable, without leaking stack traces or internal details;
7. has tests for generation, propagation, redaction, error mapping, and failure behavior.

Do not add a `try/catch` or notifier at every function mechanically. Instrument meaningful boundaries and preserve error semantics. Excess logging creates noise and privacy risk; logs should answer who/what operation, where it failed, when, with what safe context, and what happened next.

## Agent completion checklist

- [ ] I reproduced or precisely specified the user-visible failure.
- [ ] I traced the active code path across all relevant layers and async boundaries.
- [ ] I identified the earliest incorrect state and supported it with evidence.
- [ ] I checked whether errors are propagated, translated, swallowed, or retried.
- [ ] I considered partial writes, duplicate execution, and user-visible stale state.
- [ ] I protected secrets and personal data in logs and examples.
- [ ] I verified the relevant success and failure behavior and reported limits honestly.
- [ ] I documented any missing correlation/error IDs as a concrete observability gap.
