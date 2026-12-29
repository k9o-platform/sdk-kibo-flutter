import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import 'insecure_http.dart';
import 'kibo_error.dart';
import 'region.dart';
import 'vault_namespace.dart';
import 'dot_segments.dart';

/// Refuses a plain-http address off loopback unless the caller opts in; returns it when it passes.
String _checkedBaseUrl(String baseUrl, bool? allowInsecureHttp) {
  final Uri uri;
  try {
    uri = Uri.parse(baseUrl);
  } catch (_) {
    return baseUrl;
  }
  final refusal = checkInsecureBaseUrl(uri, allowInsecureHttp: allowInsecureHttp);
  if (refusal != null) {
    throw KiboError.platform(
      refusal.code,
      refusal.message,
      recommendation: refusal.hint,
      context: {'host': refusal.host},
    );
  }
  return baseUrl;
}

KiboError _redirectRefused(RedirectRefusal r) => KiboError.platform(
  r.code,
  r.message,
  recommendation: r.hint,
  status: r.status == 0 ? null : r.status,
  context: {
    'status': r.status,
    'locationOrigin': r.locationOrigin,
    'reason': r.reason.wire,
  },
);

/// Kilimanjaro Kibo (vault) SDK.
///
/// [KiboClient] is the entry point. `client.vault.secrets.*` is the typed
/// secrets surface over `/@<projectSlug>/vault/secrets`.
///
/// Example:
/// ```dart
/// final kibo = KiboClient(orgBaseUrl: 'https://acme.api.k9o.dev', projectSlug: 'my-project');
/// final summary = await kibo.vault.secrets.create(
///   name: 'db/pw',
///   value: 'hunter2',
/// );
/// ```
class KiboClient {
  final String _orgBaseUrl;
  final String _projectSlug;
  final http.Client _httpClient;
  final http.Client Function() _probeClient;
  Future<String>? _origin;

  /// The effective plain-http opt-in: the `allowInsecureHttp` argument, else `K9O_ALLOW_INSECURE_HTTP`.
  final bool _allowInsecureHttp;

  /// `client.vault.*` — see [VaultNamespace].
  late final VaultNamespace vault;

  /// [allowInsecureHttp] `true` allows a plain `http://` address to a host that is not loopback, for an internal or
  /// air-gapped install; credentials and tokens then travel unencrypted, and one warning per host says so. `false`
  /// refuses it even when `K9O_ALLOW_INSECURE_HTTP` is `1` or `true`; null follows that variable. Without it, plain
  /// http off loopback throws a [KiboError.platform] with code `K9O_INVALID_BASE_URL`.
  ///
  /// With a short address (`https://acme.api.k9o.dev`) the client finds the regional host once and sends every call there.
  /// That one request never uses [httpClient], which may add your credential: it goes through a client that [probeClient]
  /// opens (default: a new `Client`), closed after use. Pass [probeClient] for a proxy or trust settings of your own; it
  /// must not add a credential, or on the web turn on `withCredentials`.
  KiboClient({
    required String orgBaseUrl,
    required String projectSlug,
    http.Client? httpClient,
    http.Client Function()? probeClient,
    bool? allowInsecureHttp,
  })  : _orgBaseUrl = _checkedBaseUrl(
          orgBaseUrl.replaceAll(RegExp(r'/$'), ''),
          allowInsecureHttp,
        ),
        _allowInsecureHttp = resolveInsecureHttpOptIn(allowInsecureHttp),
        _projectSlug = projectSlug,
        _probeClient = probeClient ?? http.Client.new,
        _httpClient = httpClient ?? http.Client() {
    vault = VaultNamespace(this);
  }

  // MARK: - Internal transport (used by the `vault.*` namespace classes; not
  // part of the package's public API surface beyond this library).

  /// The origin requests go to: the regional one once learned. A failed probe is not kept, so the next call asks again.
  Future<String> _resolveOrigin() {
    final hit = _origin;
    if (hit != null) return hit;
    late final Future<String> p;
    p = probeRegion(_probeClient, _orgBaseUrl).then((r) {
      // An address a 421 named in the meantime is kept.
      if (!r.cacheable && identical(_origin, p)) _origin = null;
      return r.origin;
    });
    return _origin = p;
  }

  /// Builds a project-scoped URI: `<regional origin>/@<projectSlug>/<subPath>?<query>`.
  /// Null-valued query entries are dropped (so optional params, e.g. `list`'s
  /// `prefix`/`cursor`/`limit`, are omitted rather than sent as `"null"`).
  Future<Uri> buildUri(String subPath, Map<String, String?> query) async {
    final cleanedQuery = <String, String>{
      for (final entry in query.entries)
        if (entry.value != null) entry.key: entry.value!,
    };
    final address = '${await _resolveOrigin()}/@$_projectSlug/$subPath';
    if (hasDotSegment(address)) {
      throw const KiboError.invalidFieldValue('the request path must not hold a dot segment');
    }
    final uri = Uri.parse(address);
    return cleanedQuery.isEmpty
        ? uri
        : uri.replace(queryParameters: cleanedQuery);
  }

  /// Performs the HTTP call and returns the decoded `data` field of the
  /// envelope (`{data, meta}`), or `null` for a 204/empty body.
  /// Throws a [KiboError] on any transport, decoding, or non-2xx failure.
  Future<dynamic> request(
    String method,
    Uri uri, {
    Map<String, String>? headers,
    Object? body,
  }) async {
    final mergedHeaders = <String, String>{
      HttpHeaders.acceptHeader: 'application/json',
      'User-Agent': 'k9o-kibo-flutter',
      if (body != null) HttpHeaders.contentTypeHeader: 'application/json',
      ...?headers,
    };
    final encodedBody = body != null ? jsonEncode(body) : null;

    http.Response response;
    try {
      if (!const {'GET', 'POST', 'PUT', 'DELETE'}.contains(method)) {
        throw ArgumentError('Unsupported HTTP method: $method');
      }
      response = await http.Response.fromStream(
        await sendToRegion(
          uri,
          path: uri.path,
          remember: (origin) => _origin = Future.value(origin),
          build: (url) {
            final req = http.Request(method, url)..headers.addAll(mergedHeaders);
            if (encodedBody != null && method != 'GET' && method != 'DELETE') {
              req.body = encodedBody;
            }
            return req;
          },
          send: (req) => sendWithRedirectPolicy(
            _httpClient,
            req,
            allowInsecureHttp: _allowInsecureHttp,
            // A redirect to another origin is refused; only a presigned read path follows one hop.
            presignedRead: isPresignedReadPath(req.url.path),
            makeError: _redirectRefused,
          ),
        ),
      );
    } on KiboError {
      rethrow;
    } catch (e) {
      throw KiboError.network(e);
    }

    if (response.statusCode >= 200 && response.statusCode < 300) {
      if (response.statusCode == 204 || response.body.isEmpty) return null;
      try {
        final json = jsonDecode(response.body) as Map<String, dynamic>;
        return json['data'];
      } catch (e) {
        throw KiboError.decoding(e);
      }
    }
    throw kiboErrorFromResponse(response.statusCode, response.body);
  }
}
