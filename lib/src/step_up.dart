import 'dart:convert';

/// The step-up challenge of a 401 `K9O_STEP_UP_REQUIRED` (the gateway's
/// `context.step_up`). Answer it with a [StepUpHook] passed to
/// `VaultSecrets.reveal`.
class StepUpChallenge {
  /// Echoed back unchanged in the proof.
  final String scopeSetRoot;

  /// Echoed back unchanged in the proof; the challenge is single use.
  final String nonce;

  /// The lowest assurance tier that satisfies the challenge, for example
  /// `T3_KEY_POSSESSION`.
  final String? minTier;

  /// The proof methods on offer, for example `webauthn` or `dpop`.
  final List<String> methods;

  /// How long the challenge lives, in seconds: approve promptly.
  final int? maxAgeSec;

  /// True when a proof is good for one request.
  final bool? singleUse;

  /// The WebAuthn relying-party id, when the gateway names one.
  final String? rpId;

  const StepUpChallenge({
    required this.scopeSetRoot,
    required this.nonce,
    this.minTier,
    this.methods = const [],
    this.maxAgeSec,
    this.singleUse,
    this.rpId,
  });

  /// Null when [raw] is not a challenge with a `scopeSetRoot` and a `nonce`,
  /// or when no step-up can meet the refusal (`{unsatisfiable: true}`, or
  /// [reason] `session_required`: the action needs a person's Console session).
  static StepUpChallenge? fromContext(Object? raw, {Object? reason}) {
    if (raw is! Map || raw['unsatisfiable'] == true) return null;
    if (reason == 'session_required') return null;
    final root = raw['scope_set_root'];
    final nonce = raw['nonce'];
    if (root is! String || root.isEmpty || nonce is! String || nonce.isEmpty) {
      return null;
    }
    final methods = raw['methods'];
    final age = raw['max_age_sec'];
    return StepUpChallenge(
      scopeSetRoot: root,
      nonce: nonce,
      minTier: raw['min_tier'] is String ? raw['min_tier'] as String : null,
      methods:
          methods is List ? methods.whereType<String>().toList() : const [],
      maxAgeSec: age is num ? age.toInt() : null,
      singleUse: raw['single_use'] is bool ? raw['single_use'] as bool : null,
      rpId: raw['rp_id'] is String ? raw['rp_id'] as String : null,
    );
  }
}

/// What a [StepUpHook] receives: the challenge and the request being retried
/// (a DPoP proof binds to [method] and [url]).
class StepUpRequest {
  final StepUpChallenge challenge;
  final String method;
  final Uri url;
  const StepUpRequest(this.challenge, this.method, this.url);
}

/// A [StepUpHook]'s answer: one of the offered methods and that method's own
/// proof, a JSON object such as `{'jws': '...'}` for dpop or
/// `{'response': assertion}` for webauthn. Never shown in [toString].
class StepUpProof {
  final String method;
  final Map<String, Object?> proof;
  const StepUpProof(this.method, this.proof);
  @override
  String toString() => 'StepUpProof(method: $method, proof: <redacted>)';
}

/// Produces the proof for a step-up challenge. No gateway route mints one:
/// your code does, with the person's key.
typedef StepUpHook = Future<StepUpProof> Function(StepUpRequest request);

/// The header that carries the hook's proof.
const stepUpProofHeader = 'x-k9o-step-up-proof';

/// The header that carries a person's browser-approved hand-off proof.
const stepUpHandoffHeader = 'x-k9o-step-up-handoff';

final _handoffFormat = RegExp(r'^[A-Za-z0-9_-]{16,512}$');

/// Whether [proof] has the shape of a hand-off proof.
bool isStepUpHandoff(String proof) => _handoffFormat.hasMatch(proof);

/// base64url (no padding) of `{scope_set_root, nonce, method, proof}`.
String encodeStepUpProof(StepUpChallenge challenge, StepUpProof answer) {
  final json = jsonEncode({
    'scope_set_root': challenge.scopeSetRoot,
    'nonce': challenge.nonce,
    'method': answer.method,
    'proof': answer.proof,
  });
  return base64Url.encode(utf8.encode(json)).replaceAll('=', '');
}
