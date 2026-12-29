import 'dart:convert';

import 'package:http/http.dart' as http;

/// Structure of a gateway API host, read from the host itself (never matched against an apex list).
class ApiHost {
  /// First label of an org host (`acme` in `acme.api.corp.internal`); null for a platform host.
  final String? orgSlug;

  /// `api` or `api-staging`.
  final String family;

  /// 4-character region code when the host is regional (`api-de01`), else null (region-free).
  final String? region;

  /// Everything after the gateway label.
  final String apex;
  const ApiHost(this.orgSlug, this.family, this.region, this.apex);
}

final RegExp _apiLabel = RegExp(r'^(api|api-staging)(?:-([a-z]{2}\d{2}))?$');
final RegExp _slug = RegExp(r'^[a-z][a-z0-9-]{1,62}$');

/// Reads org slug and region out of a gateway host. Null for any other shape
/// (localhost, an IP, a single-label host), which callers use exactly as given.
ApiHost? parseApiHost(String host) {
  final labels = host.toLowerCase().split('.');
  if (labels.any((l) => l.isEmpty)) return null;
  ApiHost? mk(String gateway, String? org, List<String> rest) {
    final m = _apiLabel.firstMatch(gateway);
    if (m == null || rest.isEmpty) return null;
    return ApiHost(org, m.group(1)!, m.group(2), rest.join('.'));
  }

  if (labels.length >= 3 &&
      _slug.hasMatch(labels[0]) &&
      !labels[0].endsWith('-') &&
      _apiLabel.hasMatch(labels[1])) {
    return mk(labels[1], labels[0], labels.sublist(2));
  }
  if (labels.length >= 2 && _apiLabel.hasMatch(labels[0])) {
    return mk(labels[0], null, labels.sublist(1));
  }
  return null;
}

/// The regional origin a `Location` may name for [host], or null if it is not exactly that
/// (https, no userinfo or port, same org, same family, same apex, with a region code).
String? regionalOriginFromLocation(String host, String location, String base) {
  final from = parseApiHost(host);
  if (from == null || from.orgSlug == null || from.region != null) return null;
  final Uri u;
  try {
    u = Uri.parse(base).resolve(location);
  } catch (_) {
    return null;
  }
  if (u.scheme != 'https' || u.userInfo.isNotEmpty || u.hasPort) return null;
  final to = parseApiHost(u.host);
  if (to == null || to.region == null) return null;
  if (to.orgSlug != from.orgSlug ||
      to.family != from.family ||
      to.apex != from.apex) {
    return null;
  }
  return 'https://${u.host}';
}

/// The regional address a 421's `context.base_url` names for the organization [asked] was sent to, or null. Pure.
String? regionalOriginFromRefusal(Uri asked, Object? baseUrl) {
  if (baseUrl is! String) return null;
  // The address exactly: no user information, port, path, query or fragment can be spelled this way.
  final named = RegExp(r'^https://([a-z0-9.-]+)/?$').firstMatch(baseUrl)?.group(1);
  if (named == null) return null;
  final askedHost = asked.host.toLowerCase();
  final from = parseApiHost(askedHost);
  final to = parseApiHost(named);
  if (from == null || from.orgSlug == null || to == null || to.region == null || named == askedHost) return null;
  if (to.orgSlug != from.orgSlug || to.family != from.family || to.apex != from.apex) return null;
  return 'https://$named';
}

/// Routes whose answer can come from code behind the gateway (an extension, a function, an MCP server, a model,
/// billing): a 421 there is not the gateway's. The key set is read from one address only.
final RegExp _passThrough = RegExp(
  r'^(/@[^/]+)?/(billing(/|$)|(extensions/|mcp/?$|mcp/servers/[^/]+/call/?$|functions/[^/]+/invoke/?$|compute/llms/[^/]+/invoke(-stream)?/?$|ai/|data/[^/]+/actions/[^/]+/?$|showroom/agent/invoke/?$|rampart/jwks/?$))',
);

/// A dot segment, a backslash or a control character can move a path to another route.
final RegExp _movesThePath = RegExp(r'[\x00-\x1f\\\x7f]|(^|/)\.\.?(/|$)');
final RegExp _plainEscape = RegExp('%(2[de]|3[0-9]|4[0-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9ae])', caseSensitive: false);

/// Decided on the path as a server may read it. In doubt it passes through: the only cost is a 421 that is not
/// followed.
bool passesThrough(String path) {
  final read = path
      .split(RegExp(r'[?#]'))
      .first
      .replaceAllMapped(_plainEscape, (m) => String.fromCharCode(int.parse(m[1]!, radix: 16)))
      .replaceAll(RegExp('/{2,}'), '/')
      .toLowerCase();
  return _movesThePath.hasMatch(read) || _passThrough.hasMatch(read);
}

/// True for a call that is safe to send twice and carries no single-use proof.
bool maySendAgain(String method, Map<String, String> headers) =>
    const {'GET', 'HEAD', 'PUT', 'DELETE'}.contains(method.toUpperCase()) &&
    !headers.keys.any((h) => const {'x-k9o-step-up-proof', 'x-k9o-step-up-handoff'}.contains(h.toLowerCase()));

/// Sends what [build] makes for [url], and answers the gateway's `421 K9O_WRONG_REGION`: [remember] is given the
/// regional address it names (pass none for a call sent to an origin of its own), and a call that is safe to repeat is
/// sent there once, never again. Any other answer, the 421 of a call that is not sent again included, is returned with its body.
Future<http.StreamedResponse> sendToRegion(
  Uri url, {
  required String path,
  required http.BaseRequest Function(Uri url) build,
  required Future<http.StreamedResponse> Function(http.BaseRequest request) send,
  void Function(String origin)? remember,
}) async {
  final request = build(url);
  final res = await send(request);
  if (res.statusCode != 421 || passesThrough(path)) return res;
  final bytes = await res.stream.toBytes();
  String? origin;
  try {
    final body = jsonDecode(utf8.decode(bytes));
    if (body is Map && body['code'] == 'K9O_WRONG_REGION' && body['message'] is String) {
      final context = body['context'];
      if (context is Map) origin = regionalOriginFromRefusal(url, context['base_url']);
    }
  } on FormatException {
    // Not the gateway's JSON: the answer is the caller's.
  }
  if (origin != null) {
    remember?.call(origin);
    // A followed redirect may already have ended at that address.
    final answeredBy = res is http.BaseResponseWithUrl ? (res as http.BaseResponseWithUrl).url : res.request?.url;
    if (maySendAgain(request.method, request.headers) && !'$answeredBy'.startsWith('$origin/')) {
      return send(build(Uri.parse('$origin${url.path}${url.hasQuery ? '?${url.query}' : ''}')));
    }
  }
  return http.StreamedResponse(
    http.ByteStream.fromBytes(bytes),
    res.statusCode,
    contentLength: bytes.length,
    request: res.request,
    headers: res.headers,
    reasonPhrase: res.reasonPhrase,
  );
}

/// Result of one probe: [cacheable] is false when the answer said nothing about the address.
class RegionProbe {
  final String origin;
  final bool cacheable;
  const RegionProbe(this.origin, this.cacheable);
}

/// True when compiled for the web.
const bool _onWeb = bool.fromEnvironment('dart.library.js_interop');

/// One credential-free `HEAD` to a region-free org host; takes the `308` `Location`.
/// A browser hides that answer, so [inBrowser] lets it follow the redirect and takes the address it ended at: the
/// regional host answers `HEAD /` to any origin. No cookie goes to either host: a new browser `Client` leaves
/// `withCredentials` off, and nothing here may turn it on.
/// A regional, platform, IP or localhost [configured] origin is returned as given with no request.
/// A network failure, a 429 and a 5xx are not cacheable.
Future<RegionProbe> probeRegion(http.Client Function() open, String configured, {bool inBrowser = _onWeb}) async {
  final host = Uri.tryParse(configured)?.host ?? '';
  final parsed = parseApiHost(host);
  if (parsed == null || parsed.orgSlug == null || parsed.region != null) {
    return RegionProbe(configured, true);
  }
  final client = open();
  try {
    final req = http.Request('HEAD', Uri.parse('$configured/'))
      ..followRedirects = inBrowser
      ..headers['accept'] = '*/*';
    final res = await client.send(req);
    await res.stream.drain<void>();
    if (res.statusCode == 429 || res.statusCode >= 500) {
      return RegionProbe(configured, false);
    }
    final location = switch (res) {
      http.BaseResponseWithUrl(:final url) when inBrowser => '$url',
      _ => res.statusCode == 308 ? res.headers['location'] : null,
    };
    final origin = location == null ? null : regionalOriginFromLocation(host, location, configured);
    return RegionProbe(origin ?? configured, true);
  } catch (_) {
    return RegionProbe(configured, false);
  } finally {
    client.close();
  }
}
