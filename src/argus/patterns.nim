## Argus — the pattern primitives rule operators are built from.
##
## Globbing, path containment and CIDR membership are each easy to get subtly
## wrong in ways that turn a detection into a false negative, so they live here
## as pure functions with no dependency on the event model and are tested
## directly.

import std/[strutils, net]

# ---------------------------------------------------------------------------
# Globbing
# ---------------------------------------------------------------------------

func globCore(p, s: string; pi, si: int): bool =
  ## Backtracking glob match.
  ##
  ## `*` matches any run of characters **except** `/`, `**` matches across
  ## separators, and `?` matches one non-separator character. That is the
  ## shell convention, and it matters: `/etc/*` must not match
  ## `/etc/cron.d/evil`, or a rule meant to watch one directory silently
  ## watches a whole tree.
  ##
  ## Worst-case cost is exponential in the number of wildcards, which is fine
  ## for the handful a rule pattern contains but is why this is not exposed for
  ## untrusted patterns.
  if pi == p.len:
    return si == s.len

  if p[pi] == '*':
    if pi + 1 < p.len and p[pi + 1] == '*':
      var rest = pi + 2
      # `a/**/b` should also match `a/b`, i.e. `**` may match nothing at all
      # including the separator that follows it.
      if rest < p.len and p[rest] == '/' and globCore(p, s, rest + 1, si):
        return true
      var j = si
      while true:
        if globCore(p, s, rest, j): return true
        if j >= s.len: return false
        inc j
    else:
      var j = si
      while true:
        if globCore(p, s, pi + 1, j): return true
        if j >= s.len or s[j] == '/': return false
        inc j

  if si >= s.len:
    return false
  if p[pi] == '?':
    return s[si] != '/' and globCore(p, s, pi + 1, si + 1)
  if p[pi] != s[si]:
    return false
  globCore(p, s, pi + 1, si + 1)

func globMatch*(pattern, s: string; ignoreCase = false): bool =
  ## Shell-style glob match over the whole string.
  if ignoreCase:
    globCore(pattern.toLowerAscii, s.toLowerAscii, 0, 0)
  else:
    globCore(pattern, s, 0, 0)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

func normalizePath*(path: string): string =
  ## Lexically normalize a POSIX path: collapse repeated slashes, drop `.`
  ## components, and resolve `..` against the preceding component.
  ##
  ## Purely lexical — no filesystem access, no symlink resolution. It runs on
  ## replayed traces from other machines, where the filesystem is not there to
  ## ask. A symlinked path can therefore evade a `path_under` rule; that is a
  ## documented limitation of this educational implementation, not an
  ## oversight.
  if path.len == 0:
    return ""
  let absolute = path[0] == '/'
  var parts: seq[string]
  for part in path.split('/'):
    case part
    of "", ".":
      discard
    of "..":
      if parts.len > 0 and parts[^1] != "..":
        discard parts.pop()
      elif not absolute:
        parts.add ".."
      # A leading `..` on an absolute path has nowhere to go; drop it, which is
      # what the kernel does for `/..`.
    else:
      parts.add part
  result = parts.join("/")
  if absolute:
    result = "/" & result
  elif result.len == 0:
    result = "."

func pathUnder*(path, prefix: string; ignoreCase = false): bool =
  ## Whether `path` is `prefix` itself or lies beneath it.
  ##
  ## Compares whole components, so `/etc/passwd` is under `/etc` but
  ## `/etcetera/passwd` is not — the trap a naive `startsWith` falls into.
  if prefix.len == 0:
    return false
  var p = normalizePath(path)
  var q = normalizePath(prefix)
  if ignoreCase:
    p = p.toLowerAscii
    q = q.toLowerAscii
  if p == q:
    return true
  if q == "/":
    return p.startsWith("/")
  p.startsWith(q & "/")

# ---------------------------------------------------------------------------
# CIDR
# ---------------------------------------------------------------------------

type
  CidrRange* = object
    ## A parsed network range.
    address*: IpAddress
    prefix*: int

  CidrError* = object of ValueError

func octets(ip: IpAddress): seq[uint8] =
  case ip.family
  of IpAddressFamily.IPv4:
    @(ip.address_v4)
  of IpAddressFamily.IPv6:
    @(ip.address_v6)

proc parseCidr*(s: string): CidrRange =
  ## Parse `10.0.0.0/8`, `2001:db8::/32`, or a bare address (treated as a
  ## single host, i.e. a /32 or /128).
  let slash = s.rfind('/')
  var addrPart = s
  var prefixPart = ""
  if slash >= 0:
    addrPart = s[0 ..< slash]
    prefixPart = s[slash + 1 .. ^1]

  var ip: IpAddress
  try:
    ip = parseIpAddress(addrPart.strip())
  except ValueError:
    raise newException(CidrError, "not an IP address: '" & addrPart & "'")

  let bits = if ip.family == IpAddressFamily.IPv4: 32 else: 128
  var prefix = bits
  if prefixPart.len > 0:
    try:
      prefix = parseInt(prefixPart.strip())
    except ValueError:
      raise newException(CidrError, "not a prefix length: '" & prefixPart & "'")
    if prefix < 0 or prefix > bits:
      raise newException(CidrError,
        "prefix /" & $prefix & " out of range for " & $ip.family & " (0.." & $bits & ")")
  CidrRange(address: ip, prefix: prefix)

func contains*(r: CidrRange; ip: IpAddress): bool =
  ## Whether an address falls inside the range.
  ##
  ## An IPv4 address is never inside an IPv6 range and vice versa: mixing the
  ## families silently would make a rule mean something the author did not
  ## write.
  if r.address.family != ip.family:
    return false
  let a = octets(r.address)
  let b = octets(ip)
  var remaining = r.prefix
  for i in 0 ..< a.len:
    if remaining <= 0:
      return true
    if remaining >= 8:
      if a[i] != b[i]: return false
      remaining -= 8
    else:
      let mask = uint8(0xFF'u16 shl (8 - remaining))
      return (a[i] and mask) == (b[i] and mask)
  true

proc cidrMatch*(r: CidrRange; address: string): bool =
  ## Whether a textual address falls inside the range. A value that is not an
  ## address at all simply does not match.
  var ip: IpAddress
  try:
    ip = parseIpAddress(address.strip())
  except ValueError:
    return false
  r.contains(ip)
