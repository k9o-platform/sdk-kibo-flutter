// Plain http off loopback: the one rule every Dart client takes. This file is identical in k9o_core, k9o_gate and
// k9o_kibo (the three packages share no library); a test in each package reads the shared vectors, and the copies are
// compared with `cmp` in the batch's checks. It imports no error type: each package turns a refusal into its own error.
//
// A base URL that is `http:` and whose host is not loopback is refused when a client is built, unless the caller opts
// in on purpose. Loopback is a string match on the host, never a DNS answer: `localhost`, `127.0.0.1`, `[::1]` and any
// `*.localhost`. `localhost.evil.com` is not loopback, and neither is `127.0.0.2`.
//
// The opt-in is the environment variable `K9O_ALLOW_INSECURE_HTTP` set to exactly `1` or `true`, or the client option
// `allowInsecureHttp`. An explicit option wins over the environment in either direction. The opt-in is never read
// from or written to anything the SDK stores. When it lets a non-loopback http host through, one warning per process
// per host names the host and nothing else.
//
// Redirects follow one policy ([classifyRedirect], [sendWithRedirectPolicy]): https to http is always refused, http to
// http off loopback is refused unless the opt-in is on, a Location with a user name or password is refused, a redirect
// to another origin is refused (`K9O_REDIRECT_REFUSED`, reason `cross_origin`, naming the origin only), and a
// same-origin hop keeps every header. The one exception is a presigned read ([presignedReadRoutes],
// [isPresignedReadPath] and the `presignedRead` option): its one hop to the object store is followed as a GET with no
// body and only the headers on a short allow-list.

import 'dart:io' show Platform, stderr;
import 'dart:typed_data';

import 'package:http/http.dart' as http;

/// The environment variable that opts a process in to plain http off loopback. Only `1` and `true` turn it on.
const String insecureHttpEnv = 'K9O_ALLOW_INSECURE_HTTP';

/// The fixed hint on a refused base URL. It names the opt-in and carries no part of the URL.
const String insecureHttpHint =
    'Use an https:// base URL. An install that serves only plain http can opt in with K9O_ALLOW_INSECURE_HTTP=1 or the client option allowInsecureHttp: true; credentials and tokens then travel unencrypted.';

/// The fixed hint when an address that is not a client base URL (a signing-key set, a customer KMS or Vault address)
/// is plain http off loopback. The opt-in does not apply to it.
const String noOptInHint =
    'Use an https:// address. The plain-http opt-in does not apply here.';

/// The fixed hint when a signing-key set would be fetched over plain http off loopback.
const String keySetHint =
    'Fetch the key set over https, or pass the keys you already hold instead of a URL. The plain-http opt-in does not apply to a key set.';

const String invalidBaseUrlCode = 'K9O_INVALID_BASE_URL';
const String redirectRefusedCode = 'K9O_REDIRECT_REFUSED';

/// The most redirects a single request follows.
const int maxRedirects = 5;

/// The headers a cross-origin redirect hop keeps. Everything else is dropped: `authorization`, `dpop`, `cookie`,
/// `proxy-authorization`, `x-api-key`, every `x-k9o-*` header and any header this list does not name.
const Set<String> redirectKeepHeaders = {
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'pragma',
  'if-none-match',
  'if-modified-since',
  'if-match',
  'if-unmodified-since',
  'if-range',
  'range',
  'user-agent',
  'traceparent',
  'tracestate',
  'k9o-api-version',
};

/// True when [hostname] is a loopback host by name: `localhost`, `127.0.0.1`, `[::1]` (or `::1`, the form
/// `Uri.host` gives), or a name ending in `.localhost` with at least one label before it. Nothing is resolved.
bool isLoopbackHost(String hostname) {
  final h = hostname.toLowerCase();
  if (h == 'localhost' || h == '127.0.0.1' || h == '[::1]' || h == '::1') {
    return true;
  }
  return h.length > '.localhost'.length &&
      h.endsWith('.localhost') &&
      !h.startsWith('.');
}

/// True only for the exact strings `1` and `true`. Anything else, including `yes`, `TRUE`, `0` and an empty string, is off.
bool parseInsecureHttpOptIn(String? value) => value == '1' || value == 'true';

/// Tests only: the environment to read instead of the process's own. Null reads the process environment.
Map<String, String>? insecureHttpEnvironmentForTest;

/// The opt-in as the environment states it. A platform with no environment (the web) is off.
bool environmentInsecureHttpOptIn([Map<String, String>? environment]) {
  try {
    final env =
        environment ?? insecureHttpEnvironmentForTest ?? Platform.environment;
    return parseInsecureHttpOptIn(env[insecureHttpEnv]);
  } catch (_) {
    return false;
  }
}

/// The effective opt-in for one client. An explicit `true` or `false` wins over the environment; null leaves it to the environment.
bool resolveInsecureHttpOptIn(bool? option, [Map<String, String>? environment]) =>
    option ?? environmentInsecureHttpOptIn(environment);

/// How a base URL is treated: `allowed`, `refused` or `allowed-with-warning`.
enum Transport {
  allowed('allowed'),
  refused('refused'),
  allowedWithWarning('allowed-with-warning');

  final String wire;
  const Transport(this.wire);
}

int? _defaultPort(String scheme) =>
    scheme == 'http' ? 80 : (scheme == 'https' ? 443 : null);

/// `host` or `host:port` as typed, lower-cased, with a default port dropped and an IPv6 literal bracketed.
String hostAndPort(Uri url) {
  final raw = url.host.toLowerCase();
  if (raw.isEmpty) return '';
  final host = raw.contains(':') ? '[$raw]' : raw;
  if (url.hasPort && url.port != _defaultPort(url.scheme.toLowerCase())) {
    return '$host:${url.port}';
  }
  return host;
}

/// Classify a base URL under the rule. `https:` is allowed for any host. `http:` is allowed for a loopback host,
/// allowed with a warning for any other host when [optIn] is true, and refused otherwise. Another scheme, or no host,
/// is refused. Pure.
Transport classifyBaseUrl(Uri url, {required bool optIn}) {
  final scheme = url.scheme.toLowerCase();
  if (url.host.isEmpty) return Transport.refused;
  if (scheme == 'https') return Transport.allowed;
  if (scheme != 'http') return Transport.refused;
  if (isLoopbackHost(url.host)) return Transport.allowed;
  return optIn ? Transport.allowedWithWarning : Transport.refused;
}

/// A refused base URL, for the caller's own error type. [host] is the host as typed (with its port).
class InsecureRefusal {
  final String code;
  final String message;
  final String hint;
  final String host;
  const InsecureRefusal(this.code, this.message, this.hint, this.host);
}

/// The refusal for [host]. [hint] defaults to the one that names the opt-in; pass [noOptInHint] or [keySetHint] for an
/// address the opt-in does not cover.
InsecureRefusal insecureHttpRefusal(String host, {String hint = insecureHttpHint}) =>
    InsecureRefusal(
      invalidBaseUrlCode,
      'Plain http to $host is refused: it is not a loopback host, so credentials and tokens would travel unencrypted.',
      hint,
      host,
    );

/// The one warning line for [host]. It names the host and nothing else.
String insecureHttpWarning(String host) =>
    'warning: $host is reached over plain http; credentials and tokens travel unencrypted. Set up TLS where you can.';

final Set<String> _warned = <String>{};

/// Tests only: where the warning goes. Null means standard error.
void Function(String line)? insecureHttpWarningSinkForTest;

/// Print [insecureHttpWarning] once per process per host (to standard error unless a sink is given). True when it printed.
bool warnInsecureHttpOnce(String host, {void Function(String line)? sink}) {
  if (!_warned.add(host.toLowerCase())) return false;
  final line = insecureHttpWarning(host);
  final out = sink ?? insecureHttpWarningSinkForTest;
  if (out != null) {
    out(line);
  } else {
    try {
      stderr.writeln(line);
    } catch (_) {
      // A platform with no standard error (the web) prints nothing.
    }
  }
  return true;
}

/// Tests only: forget which hosts were warned about.
void resetInsecureHttpWarningsForTest() => _warned.clear();

/// Apply the rule to a base URL at client construction: classify it, print the once-per-host warning when the opt-in
/// lets a non-loopback http host through, and return the refusal (null when the URL passes).
InsecureRefusal? checkInsecureBaseUrl(
  Uri url, {
  bool? allowInsecureHttp,
  Map<String, String>? environment,
  void Function(String line)? warn,
}) {
  final optIn = resolveInsecureHttpOptIn(allowInsecureHttp, environment);
  final host = hostAndPort(url);
  switch (classifyBaseUrl(url, optIn: optIn)) {
    case Transport.allowed:
      return null;
    case Transport.allowedWithWarning:
      warnInsecureHttpOnce(host, sink: warn);
      return null;
    case Transport.refused:
      return insecureHttpRefusal(host);
  }
}

/// An address the opt-in never covers (a customer KMS or Vault address, a signing-key set): `https:` for any host,
/// `http:` for loopback only, whatever the opt-in says. Returns the refusal, or null when the address passes.
InsecureRefusal? checkHttpsOnlyAddress(Uri url, {String hint = noOptInHint}) =>
    classifyBaseUrl(url, optIn: false) == Transport.refused
    ? insecureHttpRefusal(hostAndPort(url), hint: hint)
    : null;

// ---------------------------------------------------------------------------------------------------------------------
// Redirects

/// True for a header a cross-origin hop must not carry.
bool isCredentialHeader(String name) =>
    !redirectKeepHeaders.contains(name.toLowerCase());

/// A copy of [headers] with only the allow-listed names.
Map<String, String> stripCredentialHeaders(Map<String, String> headers) => {
  for (final e in headers.entries)
    if (!isCredentialHeader(e.key)) e.key: e.value,
};

enum RedirectDecision {
  followKeepCredentials('follow-keep-credentials'),
  followDropCredentials('follow-drop-credentials'),
  refuse('refuse');

  final String wire;
  const RedirectDecision(this.wire);
}

/// `scheme://host[:port]` with a default port dropped.
String originOf(Uri url) => '${url.scheme.toLowerCase()}://${hostAndPort(url)}';

/// Decide one redirect hop from [from] to [to] (both absolute). Pure.
///   - [to] that is not http(s), or carries a user name or password: refuse.
///   - `https:` to `http:`: refuse, whatever the host (a downgrade), loopback included.
///   - `http:` to `http:` off loopback: refuse unless [optIn].
///   - Otherwise follow; keep credentials only when the origin is unchanged.
RedirectDecision classifyRedirect(Uri from, Uri to, {required bool optIn}) {
  final ts = to.scheme.toLowerCase();
  final fs = from.scheme.toLowerCase();
  if ((ts != 'https' && ts != 'http') || to.host.isEmpty) {
    return RedirectDecision.refuse;
  }
  if (to.userInfo.isNotEmpty) return RedirectDecision.refuse;
  if (ts == 'http') {
    if (fs != 'http') return RedirectDecision.refuse;
    if (!isLoopbackHost(to.host) && !optIn) return RedirectDecision.refuse;
  }
  return originOf(from) == originOf(to)
      ? RedirectDecision.followKeepCredentials
      : RedirectDecision.followDropCredentials;
}

/// The decision for one hop of an ordinary call: a hop to another origin is refused instead of followed without
/// credentials. Same-origin hops decide as [classifyRedirect] does. Pure.
RedirectDecision classifySameOriginRedirect(Uri from, Uri to, {required bool optIn}) {
  final decision = classifyRedirect(from, to, optIn: optIn);
  return decision == RedirectDecision.followDropCredentials ? RedirectDecision.refuse : decision;
}

/// The routes whose answer is a redirect to a presigned object URL on another origin: the only calls that follow a
/// redirect to another origin. Each route is a list of segment patterns: `@` is one segment starting with `@` followed
/// by at least one character (a project root), `*` is one non-empty segment, `**` is one or more non-empty segments
/// (last position only), and any other entry is a literal segment.
const List<List<String>> presignedReadRoutes = [
  // GET /@<projectSlug>/storage/public/<bucket>/<object key>: the public storage read.
  ['@', 'storage', 'public', '*', '**'],
];

/// True when a request path is one of [presignedReadRoutes]. The query and fragment are ignored. The path must be
/// absolute with no empty segment and no `.` or `..` segment (percent-encoded or not), so an object key or slug cannot
/// turn another route into a match. The match is exact and case-sensitive. Pure.
bool isPresignedReadPath(String path) {
  final cut = path.indexOf(RegExp(r'[?#]'));
  final p = cut >= 0 ? path.substring(0, cut) : path;
  if (!p.startsWith('/')) return false;
  final segs = p.substring(1).split('/');
  for (final x in segs) {
    final d = x.replaceAll(RegExp(r'%2e', caseSensitive: false), '.');
    if (x.isEmpty || d == '.' || d == '..') return false;
  }
  return presignedReadRoutes.any((route) {
    final open = route.last == '**';
    if (open ? segs.length < route.length : segs.length != route.length) return false;
    for (var i = 0; i < route.length; i++) {
      final pat = route[i];
      final seg = segs[i];
      if (pat == '@') {
        if (seg.length <= 1 || !seg.startsWith('@')) return false;
      } else if (pat != '*' && pat != '**' && seg != pat) {
        return false;
      }
    }
    return true;
  });
}

/// Why a redirect was refused.
enum RedirectReason {
  noLocation('no_location'),
  badLocation('bad_location'),
  downgrade('downgrade'),
  insecureHttp('insecure_http'),
  bodyCrossOrigin('body_cross_origin'),
  presignedOneHop('presigned_one_hop'),
  loop('loop'),
  tooMany('too_many'),
  notARedirect('not_a_redirect'),
  opaque('opaque'),
  runtimeFollowed('runtime_followed'),
  crossOrigin('cross_origin');

  final String wire;
  const RedirectReason(this.wire);
}

/// A refused redirect. Names the status and the Location's origin, never its path or query.
class RedirectRefusal {
  final String code;
  final String message;
  final String? hint;
  final int status;
  final String? locationOrigin;
  final RedirectReason reason;
  const RedirectRefusal(
    this.code,
    this.message,
    this.hint,
    this.status,
    this.locationOrigin,
    this.reason,
  );
}

RedirectRefusal redirectRefusal(
  int status,
  String? locationOrigin,
  RedirectReason reason,
) {
  final where = locationOrigin == null
      ? 'no usable Location'
      : 'Location $locationOrigin';
  final why = switch (reason) {
    RedirectReason.noLocation => 'the response has no Location',
    RedirectReason.badLocation => 'the Location is not an http(s) URL',
    RedirectReason.downgrade => 'it leaves https for plain http',
    RedirectReason.insecureHttp => 'it goes to plain http off loopback',
    RedirectReason.bodyCrossOrigin =>
      'it would send the request body to another origin',
    RedirectReason.presignedOneHop =>
      'a presigned read follows one redirect, as a GET without a body',
    RedirectReason.loop => 'it loops',
    RedirectReason.tooMany => 'more than $maxRedirects redirects',
    RedirectReason.notARedirect =>
      'this status is not a redirect the client follows',
    RedirectReason.opaque => 'this runtime hides the redirect from the client',
    RedirectReason.runtimeFollowed =>
      'the runtime followed it on its own, to a target the policy refuses or with credentials to another origin',
    RedirectReason.crossOrigin =>
      'it goes to another origin, and this call stays on one origin',
  };
  final hint =
      (reason == RedirectReason.downgrade ||
          reason == RedirectReason.insecureHttp)
      ? 'Serve the redirect target over https.'
      : null;
  return RedirectRefusal(
    redirectRefusedCode,
    'The server answered ${status == 0 ? 'with a redirect' : status} ($where); not followed: $why.',
    hint,
    status,
    locationOrigin,
    reason,
  );
}

String? _originOrNull(String location, Uri base) {
  try {
    final u = base.resolve(location);
    return u.host.isEmpty ? null : originOf(u);
  } catch (_) {
    return null;
  }
}

const Set<int> _followed = {301, 302, 303, 307, 308};

/// Send [initial] through [client] under the redirect policy and return the final streamed response.
///
/// The request goes out with `followRedirects = false`, so the client reports each 3xx instead of following it, and
/// this loop applies the policy per hop: only 301, 302, 303, 307 and 308, at most [maxRedirects] hops. 303 (and 301 or
/// 302 after a POST) becomes a GET with no body; 307 and 308 keep the method and body. A hop the policy refuses keeps
/// its own reason; a hop to another origin is then refused as `cross_origin` ([classifySameOriginRedirect]), also when
/// the client followed it on its own, and a same-origin hop is followed within [maxRedirects] with every header. With
/// [presignedRead] (see [isPresignedReadPath]) one hop to another origin is followed, as a GET with no body and only
/// [redirectKeepHeaders]: a hop that would send a body is refused (`body_cross_origin`), and no redirect after it is
/// followed (`presigned_one_hop`). With [sameOriginOnly] (a signing-key set read) a hop to another origin is refused
/// outright. 304 and every non-3xx answer are returned as they are.
///
/// A client that followed a redirect on its own (a custom [http.Client]) reports where it ended through
/// `BaseResponseWithUrl.url`; that is caught after the hop and refused when the policy would have refused it, or when
/// a credential travelled to another origin. On Flutter web the browser's fetch reports a redirect as a failed request,
/// which the client surfaces as its network error.
Future<http.StreamedResponse> sendWithRedirectPolicy(
  http.Client client,
  http.BaseRequest initial, {
  required bool allowInsecureHttp,
  bool sameOriginOnly = false,
  bool presignedRead = false,
  required Object Function(RedirectRefusal refusal) makeError,
}) async {
  var current = initial.url;
  var method = initial.method.toUpperCase();
  // Finalize first: a multipart request sets its content-type (with the boundary) there.
  final bytes = await initial.finalize().toBytes();
  final headers = <String, String>{
    for (final e in initial.headers.entries)
      if (e.key.toLowerCase() != 'content-length') e.key.toLowerCase(): e.value,
  };
  Uint8List? body;
  if (bytes.isNotEmpty) body = bytes;
  final pinnedOrigin = sameOriginOnly ? originOf(current) : null;
  final visited = <String>{current.toString()};
  var hop = 0;
  var leftOrigin = false;
  while (true) {
    final req = http.Request(method, current)
      ..followRedirects = false
      ..headers.addAll(headers);
    if (body != null) req.bodyBytes = body;
    final res = await client.send(req);

    final status = res.statusCode;
    if (status < 300 || status > 399 || status == 304) {
      // A client that follows redirects itself reports where it ended; the hop has already happened.
      final reached = res is http.BaseResponseWithUrl
          ? (res as http.BaseResponseWithUrl).url
          : null;
      if (reached != null && reached.toString() != current.toString()) {
        if (pinnedOrigin != null && originOf(reached) != pinnedOrigin) {
          await res.stream.drain<void>();
          throw makeError(
            redirectRefusal(0, originOf(reached), RedirectReason.crossOrigin),
          );
        }
        final decision = classifyRedirect(
          current,
          reached,
          optIn: allowInsecureHttp,
        );
        if (!presignedRead && decision == RedirectDecision.followDropCredentials) {
          await res.stream.drain<void>();
          throw makeError(
            redirectRefusal(0, originOf(reached), RedirectReason.crossOrigin),
          );
        }
        final carried = headers.keys.any(isCredentialHeader) || body != null;
        if (decision == RedirectDecision.refuse ||
            (decision == RedirectDecision.followDropCredentials && carried)) {
          await res.stream.drain<void>();
          throw makeError(
            redirectRefusal(0, originOf(reached), RedirectReason.runtimeFollowed),
          );
        }
      }
      return res;
    }

    // A redirect: read nothing from its body.
    await res.stream.drain<void>();
    final location = res.headers['location'];
    if (!_followed.contains(status)) {
      throw makeError(
        redirectRefusal(
          status,
          location == null ? null : _originOrNull(location, current),
          RedirectReason.notARedirect,
        ),
      );
    }
    if (location == null || location.trim().isEmpty) {
      throw makeError(redirectRefusal(status, null, RedirectReason.noLocation));
    }
    final Uri next;
    try {
      next = current.resolve(location.trim());
    } catch (_) {
      throw makeError(redirectRefusal(status, null, RedirectReason.badLocation));
    }
    final nextOrigin = next.host.isEmpty ? null : originOf(next);
    if (pinnedOrigin != null && nextOrigin != pinnedOrigin) {
      throw makeError(
        redirectRefusal(status, nextOrigin, RedirectReason.crossOrigin),
      );
    }
    final decision = classifyRedirect(current, next, optIn: allowInsecureHttp);
    if (decision == RedirectDecision.refuse) {
      final ns = next.scheme.toLowerCase();
      final badShape = (ns != 'http' && ns != 'https') || next.userInfo.isNotEmpty;
      final reason = badShape
          ? RedirectReason.badLocation
          : (current.scheme.toLowerCase() == 'https'
                ? RedirectReason.downgrade
                : RedirectReason.insecureHttp);
      throw makeError(redirectRefusal(status, nextOrigin, reason));
    }
    if (leftOrigin) {
      throw makeError(
        redirectRefusal(status, nextOrigin, RedirectReason.presignedOneHop),
      );
    }
    if (!presignedRead && decision == RedirectDecision.followDropCredentials) {
      throw makeError(
        redirectRefusal(status, nextOrigin, RedirectReason.crossOrigin),
      );
    }
    hop++;
    if (hop > maxRedirects) {
      throw makeError(redirectRefusal(status, nextOrigin, RedirectReason.tooMany));
    }
    if (!visited.add(next.toString())) {
      throw makeError(redirectRefusal(status, nextOrigin, RedirectReason.loop));
    }
    // Method and body, as a browser does: 303 -> GET (HEAD stays HEAD); 301/302 after a POST -> GET; 307/308 unchanged.
    if ((status == 303 && method != 'HEAD') ||
        ((status == 301 || status == 302) && method == 'POST')) {
      method = 'GET';
      body = null;
      headers.remove('content-type');
    }
    if (decision == RedirectDecision.followDropCredentials) {
      if (body != null) {
        throw makeError(
          redirectRefusal(status, nextOrigin, RedirectReason.bodyCrossOrigin),
        );
      }
      if (method != 'GET') {
        throw makeError(
          redirectRefusal(status, nextOrigin, RedirectReason.presignedOneHop),
        );
      }
      final kept = stripCredentialHeaders(headers);
      headers
        ..clear()
        ..addAll(kept);
      leftOrigin = true;
    }
    current = next;
  }
}
