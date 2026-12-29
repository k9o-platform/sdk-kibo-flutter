/// Whether the path of [address] (a path, or a full address) holds a segment that is `.` or `..` once `%2e` is read as
/// a dot. URL parsing collapses such a segment, so this reads the text before it is parsed. The query is not read.
bool hasDotSegment(String address) {
  var path = address;
  final scheme = path.startsWith('/') ? -1 : path.indexOf('://');
  if (scheme >= 0) {
    final slash = path.indexOf(RegExp(r'[/?#]'), scheme + 3);
    path = slash < 0 ? '' : path.substring(slash);
  }
  final end = path.indexOf(RegExp(r'[?#]'));
  if (end >= 0) path = path.substring(0, end);
  return path.split(RegExp(r'[/\\]')).any((segment) {
    final plain = segment.replaceAll(RegExp('%2e', caseSensitive: false), '.');
    return plain == '.' || plain == '..';
  });
}
