# k9o_kibo Flutter SDK — Changelog

## 1.6.0

### Upgrading from 1.5

- The platform's address is now `api.k9o.dev`. The old address, `api.k9o.io`, has been switched off, so earlier versions cannot connect on their default address: upgrade, or set the base URL to `https://api.k9o.dev` (your organization's own address is `https://<org>.api.k9o.dev`). Change any `k9o.io` address in your configuration, network allow-lists and content security policies too.
- Upgrade the gateway first or together: the wire JSON is snake_case, this release needs a gateway of the same generation, and the gateway refuses the old camelCase spellings (400 `K9O_RETIRED_WIRE_KEY`).
- Anything of yours that reads the step-up challenge reads `scope_set_root`, `min_tier`, `max_age_sec`, `single_use` and `rp_id`.

### Breaking (names and ids in requests)

- Names and ids are always escaped in request addresses, and a name that is only dots is refused.

### Breaking (wire names)

- The step-up challenge is read, and the `x-k9o-step-up-proof` header is sent, with the gateway's snake_case names (`scope_set_root`, `min_tier`, `max_age_sec`, `single_use`, `rp_id`). The SDK's own names do not change; the old spellings are not read.

### Breaking

- The vault's secrets JSON is snake_case (`new_path`, `owner_id`, `revealed_at`, `attestation_tier`, `next_cursor`). This version needs a gateway that speaks it; the Dart API is unchanged.

### Added

- Vault reveal step-up: `vault.secrets.reveal` takes `stepUp` (a `StepUpHook` that receives `StepUpRequest(challenge, method, url)` and returns `StepUpProof(method, proof)`) and `stepUpHandoff`. Without a proof the reveal throws `KiboStepUpRequired` (`KiboError.stepUpRequired`, 401 `K9O_STEP_UP_REQUIRED`) with the challenge read from `context.step_up`. The hook is called once and the same GET is sent once more with the same `X-K9O-Reveal-Challenge` and `x-k9o-step-up-proof` (base64url of `{scopeSetRoot, nonce, method, proof}`); whatever that answers is thrown or returned (`K9O_STEP_UP_PROOF_MALFORMED` is a `KiboPlatformError`). The hand-off proof is sent once in `x-k9o-step-up-handoff`; it must match `[A-Za-z0-9_-]{16,512}`, and passing both is refused before any request (`KiboError.invalidFieldValue`).
- A plain `http://` address to a host that is not loopback is refused when the client is built (`K9O_INVALID_BASE_URL`). `allowInsecureHttp: true`, or `K9O_ALLOW_INSECURE_HTTP=1` or `true`, opts in for an internal or air-gapped install and prints one warning per host. The opt-in is never stored.
- Redirects are followed by the client with `followRedirects` off: a downgrade to http, a `Location` with a user name or password, and a request body sent to another origin are refused (`K9O_REDIRECT_REFUSED`); a hop to another origin drops every header except an allow-list.

### Fixed (gateway codes on vault errors)

- A step-up refusal that no proof can meet (`context.step_up.unsatisfiable`, or reason `session_required`) never calls the reveal's step-up hook.
- A gateway `K9O_*` error the SDK does not type on its own (for example 401 `K9O_REVEAL_CHALLENGE_EXPIRED`, 409 `K9O_REVEAL_CHALLENGE_CONSUMED`, 403 `K9O_ACCESS_DENIED`) is a `KiboPlatformError` with the gateway's code, status, context and recommendation, no longer `KiboError.unknown`. A reveal whose step-up retry is refused reports the gateway's reason.

### Fixed

- A short address (`https://<org>.api.k9o.dev`) works for signed-in calls: the client finds the regional host with one request that carries no credential, and sends every call there. A temporary failure of that request is not remembered. `probeClient` sets the client that request uses.
- README: a custom `httpClient` must honour `followRedirects = false`. One that follows a redirect anyway has already sent the request to the redirect target before its answer is refused, and is caught only when its response reports where it ended.

### Fixed (regional address)

- When your organization or its project is in another region, the gateway answers `421 K9O_WRONG_REGION` with the regional address. The client now remembers that address and, for a call that is safe to repeat (`GET`, `HEAD`, `PUT`, `DELETE`), sends it there once. Any other call fails with `K9O_WRONG_REGION`, and the next one goes to the right address. The address is used only if it is your organization's own regional address, over https; a call that carries a step-up proof is never sent again, and a `421` from an extension, a function, an MCP server or a model is left alone. When the answer gives no address, the call fails with `K9O_WRONG_REGION`: nothing is remembered or sent again.

## 1.5.2

### Changed

- README: Architecture at a glance, illustrations, and the package table lists only the packages for that SDK.

## 1.5.0

### Changed

- README description.

## 1.3.0 — 2026-10-26

### Changed

- `get(name)` finds the secret by its exact name through the list route and throws `KiboError.notFound` when it is absent. It used to always fail.
- `region` is optional on every named-secret method and is sent only when you pass it.
- `delete` accepts any 2xx response.
- Response fields are read as the gateway sends them (camelCase).

### Added

- `KiboError.notFound`.
- `revealChallenge(name, {region, reason})` takes an optional `reason`.

## 1.0.0 First public release

First public release. See the README for the full API overview.
