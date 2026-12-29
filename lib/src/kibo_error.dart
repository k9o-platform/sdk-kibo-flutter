import 'dart:convert';

import 'step_up.dart';

/// Closed error taxonomy for K9O Kibo (vault) SDK operations.
/// Maps the gateway KError wire codes to Dart exception subclasses.
///
/// Same shape as `GateError` in `package:k9o_gate`: a per-package, closed
/// exception taxonomy over the platform error's `code`/`message` fields.
sealed class KiboError implements Exception {
  const KiboError();

  /// Session token missing, expired, or revoked (HTTP 401).
  const factory KiboError.unauthenticated() = _Unauthenticated;

  /// Caller lacks permission for the requested operation (HTTP 403).
  const factory KiboError.forbidden() = _Forbidden;

  /// `K9O_REVEAL_CHALLENGE_REQUIRED` — a valid single-use challenge (from
  /// `revealChallenge()`) is required but missing/invalid/expired on a `reveal()` call.
  const factory KiboError.revealChallengeRequired() = _RevealChallengeRequired;

  /// `K9O_INVALID_FIELD_VALUE` — a request field failed gateway-side validation.
  const factory KiboError.invalidFieldValue(String message) =
      _InvalidFieldValue;

  /// `K9O_NOT_FOUND` (HTTP 404) — no secret exists at that name. Also thrown by
  /// `VaultSecrets.get` when the exact name is not in the list.
  const factory KiboError.notFound(String message) = _NotFound;

  /// Transport-level failure — network unreachable, timeout, etc.
  const factory KiboError.network(Object cause) = _NetworkError;

  /// Gateway response could not be parsed into the expected shape.
  const factory KiboError.decoding(Object cause) = _DecodingError;

  /// Any other non-2xx HTTP status not covered above.
  const factory KiboError.unknown(int statusCode, String? body) = _UnknownError;

  /// A refusal the SDK makes before or instead of a gateway answer: `K9O_INVALID_BASE_URL` (plain http to a host that
  /// is not loopback without the `allowInsecureHttp` opt-in; context `{host}`) or `K9O_REDIRECT_REFUSED` (a redirect
  /// the client will not follow; context `{status, locationOrigin, reason}`). [recommendation] is a fixed hint.
  /// 401 `K9O_STEP_UP_REQUIRED`: the call needs a fresh step-up. See
  /// [KiboStepUpRequired] and `VaultSecrets.reveal`.
  const factory KiboError.stepUpRequired(
    String message, {
    StepUpChallenge? challenge,
    String? reason,
    Map<String, Object?> context,
  }) = KiboStepUpRequired;

  const factory KiboError.platform(
    String code,
    String message, {
    String? recommendation,
    int? status,
    Map<String, Object?> context,
  }) = KiboPlatformError;
}

final class _Unauthenticated extends KiboError {
  const _Unauthenticated();
  @override
  String toString() =>
      'KiboError.unauthenticated: Session expired or not authenticated.';
}

final class _Forbidden extends KiboError {
  const _Forbidden();
  @override
  String toString() =>
      'KiboError.forbidden: Access forbidden for the current session.';
}

final class _RevealChallengeRequired extends KiboError {
  const _RevealChallengeRequired();
  @override
  String toString() =>
      'KiboError.revealChallengeRequired: A valid reveal challenge is required.';
}

final class _InvalidFieldValue extends KiboError {
  final String message;
  const _InvalidFieldValue(this.message);
  @override
  String toString() => 'KiboError.invalidFieldValue: $message';
}

final class _NotFound extends KiboError {
  final String message;
  const _NotFound(this.message);
  @override
  String toString() => 'KiboError.notFound: $message';
}

final class _NetworkError extends KiboError {
  final Object cause;
  const _NetworkError(this.cause);
  @override
  String toString() => 'KiboError.network: $cause';
}

final class _DecodingError extends KiboError {
  final Object cause;
  const _DecodingError(this.cause);
  @override
  String toString() => 'KiboError.decoding: $cause';
}

/// See [KiboError.platform].
final class KiboPlatformError extends KiboError {
  final String code;
  final String message;
  final String? recommendation;
  final int? status;
  final Map<String, Object?> context;
  const KiboPlatformError(
    this.code,
    this.message, {
    this.recommendation,
    this.status,
    this.context = const {},
  });
  @override
  String toString() => 'KiboError.platform: $code: $message';
}

/// See [KiboError.stepUpRequired]. [challenge] is the step-up challenge from
/// `context.step_up`, or null when there is none to answer
/// (`context.step_up.unsatisfiable`, [reason] `secret_id_unresolved`).
final class KiboStepUpRequired extends KiboError {
  final String code = 'K9O_STEP_UP_REQUIRED';
  final int status = 401;
  final String message;
  final StepUpChallenge? challenge;
  final String? reason;
  final Map<String, Object?> context;
  const KiboStepUpRequired(
    this.message, {
    this.challenge,
    this.reason,
    this.context = const {},
  });
  @override
  String toString() => 'KiboError.stepUpRequired: $code: $message';
}

final class _UnknownError extends KiboError {
  final int statusCode;
  final String? body;
  const _UnknownError(this.statusCode, this.body);
  @override
  String toString() =>
      'KiboError.unknown: HTTP $statusCode — ${body ?? '<no body>'}';
}

// MARK: — Wire error parsing

/// Parse a non-2xx gateway response body into a [KiboError].
KiboError kiboErrorFromResponse(int statusCode, String? body) {
  if (body != null && body.isNotEmpty) {
    try {
      final Map<String, dynamic> json =
          jsonDecode(body) as Map<String, dynamic>;
      // The gateway emits a KError at the ROOT: { code, message, … }
      // with K9O_-prefixed codes — NOT wrapped in { error: … }. Strip the
      // prefix to match the typed cases (same convention as `GateError`).
      final rawCode = json['code'] as String?;
      final code = (rawCode != null && rawCode.startsWith('K9O_'))
          ? rawCode.substring(4)
          : rawCode;
      final message = json['message'] as String? ?? 'Error';
      switch (code) {
        case 'UNAUTHENTICATED':
        case 'SESSION_EXPIRED':
        case 'MISSING_TOKEN':
          return const KiboError.unauthenticated();
        case 'FORBIDDEN':
          return const KiboError.forbidden();
        case 'REVEAL_CHALLENGE_REQUIRED':
          return const KiboError.revealChallengeRequired();
        case 'INVALID_FIELD_VALUE':
          return KiboError.invalidFieldValue(message);
        case 'NOT_FOUND':
          return KiboError.notFound(message);
        case 'STEP_UP_REQUIRED' when statusCode == 401:
          final context = json['context'] is Map
              ? Map<String, Object?>.from(json['context'] as Map)
              : const <String, Object?>{};
          return KiboError.stepUpRequired(
            message,
            challenge: StepUpChallenge.fromContext(context['step_up'],
                reason: context['reason']),
            reason: context['reason'] is String
                ? context['reason'] as String
                : null,
            context: context,
          );
        case 'STEP_UP_PROOF_MALFORMED':
          return KiboError.platform(rawCode!, message, status: statusCode);
      }
      // Any other KError (for example 401 `K9O_REVEAL_CHALLENGE_EXPIRED`, 409
      // `K9O_REVEAL_CHALLENGE_CONSUMED`, 403 `K9O_ACCESS_DENIED`): the
      // gateway's code and status, unchanged.
      if (rawCode != null && rawCode.startsWith('K9O_')) {
        return KiboError.platform(
          rawCode,
          message,
          status: statusCode,
          recommendation: json['recommendation'] is String
              ? json['recommendation'] as String
              : null,
          context: json['context'] is Map
              ? Map<String, Object?>.from(json['context'] as Map)
              : const <String, Object?>{},
        );
      }
    } catch (_) {
      // Fall through to unknown() below — an unparsable body still surfaces
      // the raw statusCode/body rather than swallowing the failure.
    }
  }
  return KiboError.unknown(statusCode, body);
}
