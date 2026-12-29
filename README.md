# k9o_kibo

Official Flutter SDK for [Kilimanjaro](#84-about-kilimanjaro) Kibo.
Store, list and reveal secrets in the Kibo vault from your Flutter app.

## Contents

**A. Get started**

1. [Links](#1-links)
2. [Install](#2-install)
3. [Choose the right package](#3-choose-the-right-package)
4. [Requirements](#4-requirements)
5. [Quick start](#5-quick-start)

**B. Use Kibo**

6. [Behaviour to know about](#6-behaviour-to-know-about)

**C. Troubleshoot**

7. [Handle errors](#7-handle-errors)

**D. Reference**

8. [Appendix](#8-appendix)
   - 8.1 [Client options](#81-client-options)
   - 8.2 [Error fields](#82-error-fields)
   - 8.3 [Methods](#83-methods)
   - 8.4 [About Kilimanjaro](#84-about-kilimanjaro)
9. [License](#9-license)

## A. Get started

### 1. Links

- Website: <https://kilimanjaro.dev>
- Documentation / Developer Hub: <https://docs.kilimanjaro.dev>
- Open source
  - Platform: <https://github.com/k9o-platform>
  - Community: <https://github.com/k9o-community>

[↑ Back to Contents](#contents)

### 2. Install

```bash
dart pub add k9o_kibo:^1.6.0
```

[↑ Back to Contents](#contents)

### 3. Choose the right package

| Package | Use it when you are… | Registry | Source |
| --- | --- | --- | --- |
| `k9o_core` | Calling the platform from a Flutter app as a signed-in user. | [pub.dev](https://pub.dev/packages/k9o_core) | [sdk-flutter](https://github.com/k9o-platform/sdk-flutter) |
| `k9o_gate` | Signing users in: sign in, refresh and sign out. | [pub.dev](https://pub.dev/packages/k9o_gate) | [sdk-flutter](https://github.com/k9o-platform/sdk-flutter) |
| `k9o_kibo` | Storing, listing and revealing secrets in the vault. | [pub.dev](https://pub.dev/packages/k9o_kibo) | [sdk-kibo-flutter](https://github.com/k9o-platform/sdk-kibo-flutter) |

[↑ Back to Contents](#contents)

### 4. Requirements

- Dart 3.0 or later
- Pure Dart: it also works in Flutter apps and on Dart servers

[↑ Back to Contents](#contents)

### 5. Quick start

The example uses a project called `my-project`, which belongs to the organization `acme`.

```dart
import 'package:k9o_kibo/k9o_kibo.dart';

final kibo = KiboClient(
  orgBaseUrl: 'https://acme.api.k9o.dev',
  projectSlug: 'my-project',
);

await kibo.vault.secrets.create(name: 'db/pw', value: 'hunter2');

final challenge = await kibo.vault.secrets.revealChallenge('db/pw');
final revealed = await kibo.vault.secrets.reveal(
  'db/pw',
  challenge: challenge.challenge,
);

print(revealed.value);
```

```text
hunter2
```

Values are plaintext in your code. The SDK handles the wire encoding.

#### Plain http and redirects

The client refuses a plain `http://` address to a host that is not loopback. Construction throws a `KiboError.platform` with code `K9O_INVALID_BASE_URL` (context `{host: <host and port>}`) before anything is sent, because credentials and tokens would travel unencrypted. Loopback means `localhost`, `127.0.0.1`, `[::1]` and `*.localhost`, matched by name and never by what the name resolves to; `localhost.evil.com` is not loopback. A scheme other than `http` and `https` is refused too.

An install that serves only plain http, such as an air-gapped network, opts in explicitly: pass `allowInsecureHttp: true`, or set the environment variable `K9O_ALLOW_INSECURE_HTTP` to `1` or `true` (no other value turns it on). `allowInsecureHttp: false` turns the environment opt-in off for that client. There is no domain allow-list, and the opt-in is never saved anywhere. Each host gets one warning per process: `warning: <host> is reached over plain http; credentials and tokens travel unencrypted. Set up TLS where you can.`

**Which redirects are followed**

- The client follows redirects itself, with `followRedirects` off on every request (except, on the web, the regional address lookup, which carries no credentials): only 301, 302, 303, 307 and 308, at most 5 hops.
- A redirect from https to http is refused with or without the opt-in, and so is a `Location` that carries a user name or password.
- A redirect to another origin is refused before anything is sent there, and a same-origin one is followed within the same 5 hops with every header kept.
- The one exception is the public storage read (`/@<project>/storage/public/<bucket>/<key>`), which answers with a redirect to a presigned object URL: the client follows that one hop as a GET with no body, keeping only `Accept`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Pragma`, the `If-*` headers, `Range`, `User-Agent`, `traceparent`, `tracestate` and `K9O-API-Version` (so no `Authorization` header, cookies or `x-k9o-*` header), and follows nothing after it.

**Refusals**

- A refusal carries the code `K9O_REDIRECT_REFUSED`, the status and the origin of the target, never its path or query.

**Your own `httpClient`**

- A custom `httpClient` must honour `followRedirects = false` and hand each 3xx back as the answer (the default `Client` from `package:http` does).
- The client cannot reach into a `Client` of yours: one that follows anyway, for example a wrapper that copies the request without that flag, has already sent the request, its `Authorization` header and body included, to the redirect target.
- Its answer is then refused after the hop when the response reports where it ended (a `BaseResponseWithUrl`), as a hop to plain http or one that left the origin; a response that does not report it cannot be caught.

**Flutter web**

- On Flutter web the browser's fetch reports a redirect as a failed request, so the client surfaces its network error.

**The error**

- A refused redirect is thrown as `KiboError.platform` with code `K9O_REDIRECT_REFUSED`.

**Scope**

- The package calls the gateway's vault-secrets routes only; it holds no tenant KMS or Vault address of its own.

#### Custom transport

A transport you supply MUST NOT follow redirects: it returns a 3xx answer as it is, and the SDK applies the redirect rules itself. This is `httpClient`, and it must honour `followRedirects = false`. It MUST report the final URL where it has one, by returning a `BaseResponseWithUrl`; a response that does not report it cannot be checked. A transport that follows anyway has already sent the request, with its credential and body, to the redirect target; a check made afterwards only withholds the answer.

[↑ Back to Contents](#contents)

## B. Use Kibo

### 6. Behaviour to know about

**Reading a secret**

- Reading a secret is a two-step flow: ask for a challenge, then reveal with it.
- A reveal needs a fresh step-up. Without a proof it throws `KiboStepUpRequired` with the challenge, and the reveal challenge is not spent. Pass `stepUp` (a hook that returns `StepUpProof(method, proof)`) and the SDK answers once and resends the same GET once with the same reveal challenge, or pass `stepUpHandoff` (a person's browser-approved hand-off proof), sent once. A proof is one try and the step-up challenge expires, so approve promptly.

**Named secrets**

- `region` is optional on every named-secret method. It is sent only when you pass it.
- `get(name)` finds a secret by its exact name and returns its metadata, never its value.
- `get(name)` throws `KiboError.notFound` when no secret has that name.

**Other calls**

- `update` returns `id`, `name` and `version`, not the full summary.
- `delete` succeeds on any 2xx response.
- The client adds no `Authorization` header. To authenticate, pass an `httpClient` that adds it.
- With a short address such as `https://acme.api.k9o.dev`, the client finds your region once and sends every call to the regional host. That one request does not use your `httpClient` or its TLS settings, and carries no credential; `probeClient` sets the client it uses. On Flutter web the browser follows the redirect to the regional host, still without a credential.

[↑ Back to Contents](#contents)

## C. Troubleshoot

### 7. Handle errors

Every call throws a `KiboError`. Its `toString()` starts with the kind of error.

```dart
try {
  await kibo.vault.secrets.get('db/missing');
} on KiboError catch (error) {
  print(error);
}
```

```text
KiboError.notFound: No secret named 'db/missing' in this project.
```

See all [error cases](#82-error-fields).

[↑ Back to Contents](#contents)

## D. Reference

### 8. Appendix

- [Client options](#81-client-options)
- [Error fields](#82-error-fields)
- [Methods](#83-methods)
- [About Kilimanjaro](#84-about-kilimanjaro)

#### 8.1 Client options

`KiboClient(orgBaseUrl:, projectSlug:, httpClient:, probeClient:, allowInsecureHttp:)`

| Option | Meaning |
|---|---|
| `orgBaseUrl` | Your organization's API host, for example `https://acme.api.k9o.dev` |
| `allowInsecureHttp` | `true` allows a plain `http://` address to a host that is not loopback; `false` refuses it even when `K9O_ALLOW_INSECURE_HTTP` is set; null (default) follows the environment |
| `projectSlug` | The project's slug |
| `httpClient` | A `package:http` `Client`; default is a new `Client` |
| `probeClient` | Opens the `Client` for the one request that finds your region; default is a new `Client`, closed after use. Set it for a proxy or trust settings of your own. It must not add a credential |

#### 8.2 Error fields

| Kind | Meaning |
|---|---|
| `KiboError.unauthenticated` | The session is missing, expired or revoked |
| `KiboError.forbidden` | The session may not perform this operation |
| `KiboError.revealChallengeRequired` | The reveal challenge is missing, invalid or expired |
| `KiboError.stepUpRequired` (`KiboStepUpRequired`) | 401 `K9O_STEP_UP_REQUIRED`: the reveal needs a fresh step-up; `challenge` is the challenge to answer, or null with `reason` `secret_id_unresolved` |
| `KiboError.invalidFieldValue` | A request field failed validation |
| `KiboError.notFound` | No secret has that name |
| `KiboError.network` | The request failed in transit |
| `KiboError.decoding` | The response was not in the expected shape |
| `KiboError.unknown` | Any other non-2xx response, with the status and raw body |

#### 8.3 Methods

All methods are on `kibo.vault.secrets`.

| Method | Meaning |
|---|---|
| `list({prefix, cursor, limit})` | List secret metadata; returns `ListSecretsResult` |
| `get(name)` | One secret's metadata, found by exact name; returns `SecretSummary` |
| `create({name, value, region, visibility, metadata})` | Create a secret; returns `SecretSummary` |
| `revealChallenge(name, {region, reason})` | Get a single-use challenge; `reason` is optional |
| `reveal(name, {region, challenge, stepUp, stepUpHandoff})` | Read the plaintext value; returns `RevealSecretResult` |
| `update(name, {region, value, metadata})` | Set a new value; returns `UpdateSecretResult` |
| `rotate(name, {region})` | Re-wrap the secret under a new key; returns `RotateSecretResult` |
| `move(name, {region, newPath})` | Change the secret's path; returns `MoveSecretResult` |
| `delete(name, {region})` | Retire the secret |

#### 8.4 About Kilimanjaro

Kilimanjaro is a developer platform with a built-in governance runtime for building and operating critical applications — the ones that carry real data, real money, and real consequences. It implements the [Sovereign Application Platform architecture](https://docs.kilimanjaro.dev/architecture/sovereign-application-platform).

Developers and AI coding agents use its APIs, SDKs, and `k9o` CLI to manage application data and identity, deploy and invoke functions and AI agents, and publish and consume real-time streams. One policy language, expressed in JSON or YAML, governs platform operations; every consequential call is identified, evaluated, and recorded in a tamper-evident audit trail.

**Core Platform Components**

- **Keep (AI Security & Governance):** Guardrails, policy enforcement, and runtime controls for AI agents.
- **Pulse (Data Intelligence & Stream Processing):** Real-time event streams, live SSE feeds, and streaming analytics.
- **Gate (Identity & Data Scoping):** Authentication, session management, and automatic user- and tenant-scoped data access.
- **Kibo (Cryptographic Keys & Secrets Management):** Secrets vault and client-side encryption, with BYOK and HYOK support for externally managed cryptographic keys.
- **Governed Database (Operational Data Engine):** Policy-governed PostgreSQL access to application data, with region-pinned data residency and cross-border access controls.

[↑ Back to Contents](#contents)

### 9. License

Apache-2.0 © Formelo Inc. See `LICENSE` and `NOTICE`.

[↑ Back to Contents](#contents)
