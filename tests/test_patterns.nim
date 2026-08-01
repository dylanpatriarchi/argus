## Unit tests for the pattern primitives rule operators are built from.

import std/[unittest, net]
import argus/patterns

suite "glob: literals and wildcards":

  test "a pattern with no wildcards is exact":
    check globMatch("/usr/bin/bash", "/usr/bin/bash")
    check not globMatch("/usr/bin/bash", "/usr/bin/bash2")
    check not globMatch("/usr/bin/bash", "/usr/bin/bas")

  test "* matches a run of characters":
    check globMatch("/tmp/*.sh", "/tmp/install.sh")
    check globMatch("/tmp/*", "/tmp/x")
    check globMatch("*", "anything")

  test "* matches the empty run":
    check globMatch("/tmp/*", "/tmp/")
    check globMatch("ab*cd", "abcd")

  test "* does not cross a path separator":
    # The trap that turns "watch one directory" into "watch a whole tree".
    check not globMatch("/etc/*", "/etc/cron.d/evil")
    check globMatch("/etc/*", "/etc/passwd")

  test "** crosses separators":
    check globMatch("/etc/**", "/etc/cron.d/evil")
    check globMatch("/home/**/.ssh/authorized_keys",
                    "/home/alice/.ssh/authorized_keys")

  test "** also matches nothing, separator included":
    check globMatch("/home/**/id_rsa", "/home/id_rsa")

  test "? matches exactly one non-separator character":
    check globMatch("/dev/sd?", "/dev/sda")
    check not globMatch("/dev/sd?", "/dev/sd")
    check not globMatch("/dev/sd?", "/dev/sdab")
    check not globMatch("/a?b", "/a/b")

  test "several wildcards compose":
    check globMatch("/proc/*/fd/*", "/proc/1234/fd/7")
    check not globMatch("/proc/*/fd/*", "/proc/1234/task/9/fd/7")

  test "case can be ignored on request":
    check not globMatch("/tmp/*.SH", "/tmp/x.sh")
    check globMatch("/tmp/*.SH", "/tmp/x.sh", ignoreCase = true)

  test "empty inputs behave sensibly":
    check globMatch("", "")
    check not globMatch("", "x")
    check globMatch("*", "")

suite "path normalization":

  test "repeated and trailing slashes collapse":
    check normalizePath("/etc//passwd") == "/etc/passwd"
    check normalizePath("/etc/") == "/etc"
    check normalizePath("///") == "/"

  test "'.' components disappear":
    check normalizePath("/etc/./passwd") == "/etc/passwd"
    check normalizePath("./a/b") == "a/b"

  test "'..' resolves against the previous component":
    check normalizePath("/etc/cron.d/../passwd") == "/etc/passwd"
    check normalizePath("/a/b/c/../../d") == "/a/d"

  test "'..' above the root is dropped, as the kernel does":
    check normalizePath("/../etc") == "/etc"
    check normalizePath("/..") == "/"

  test "a relative path may keep leading '..'":
    check normalizePath("../a") == "../a"
    check normalizePath("a/../../b") == "../b"

  test "empty and dot paths":
    check normalizePath("") == ""
    check normalizePath(".") == "."

suite "path containment":

  test "a path is under itself":
    check pathUnder("/etc", "/etc")
    check pathUnder("/etc/", "/etc")

  test "a descendant is under its ancestor":
    check pathUnder("/etc/passwd", "/etc")
    check pathUnder("/etc/cron.d/job", "/etc")

  test "a sibling with a shared prefix is NOT under it":
    # The startsWith trap: /etcetera is not inside /etc.
    check not pathUnder("/etcetera/passwd", "/etc")
    check not pathUnder("/etcpasswd", "/etc")

  test "traversal is normalized before comparison":
    check pathUnder("/etc/cron.d/../passwd", "/etc")
    check not pathUnder("/etc/../tmp/x", "/etc")

  test "everything absolute is under the root":
    check pathUnder("/anything/at/all", "/")
    check pathUnder("/", "/")

  test "an empty prefix contains nothing":
    check not pathUnder("/etc/passwd", "")

  test "case can be ignored on request":
    check not pathUnder("/ETC/passwd", "/etc")
    check pathUnder("/ETC/passwd", "/etc", ignoreCase = true)

suite "CIDR parsing":

  test "an IPv4 network parses":
    let r = parseCidr("10.0.0.0/8")
    check r.prefix == 8
    check $r.address == "10.0.0.0"

  test "an IPv6 network parses":
    check parseCidr("2001:db8::/32").prefix == 32

  test "a bare address is a single host":
    check parseCidr("192.168.1.1").prefix == 32
    check parseCidr("::1").prefix == 128

  test "surrounding whitespace is tolerated":
    check parseCidr(" 10.0.0.0/8 ").prefix == 8

  test "a malformed address is rejected":
    expect CidrError:
      discard parseCidr("not-an-ip/8")

  test "a malformed prefix is rejected":
    expect CidrError:
      discard parseCidr("10.0.0.0/wide")

  test "an out-of-range prefix is rejected":
    expect CidrError:
      discard parseCidr("10.0.0.0/33")
    expect CidrError:
      discard parseCidr("2001:db8::/129")
    expect CidrError:
      discard parseCidr("10.0.0.0/-1")

suite "CIDR membership":

  test "byte-aligned prefixes":
    let r = parseCidr("10.0.0.0/8")
    check r.cidrMatch("10.1.2.3")
    check r.cidrMatch("10.255.255.255")
    check not r.cidrMatch("11.0.0.1")

  test "prefixes that split a byte":
    let r = parseCidr("192.168.1.0/25")
    check r.cidrMatch("192.168.1.0")
    check r.cidrMatch("192.168.1.127")
    check not r.cidrMatch("192.168.1.128")

  test "a /32 matches exactly one address":
    let r = parseCidr("192.168.1.5/32")
    check r.cidrMatch("192.168.1.5")
    check not r.cidrMatch("192.168.1.6")

  test "a /0 matches every address of its family":
    check parseCidr("0.0.0.0/0").cidrMatch("203.0.113.9")
    check parseCidr("::/0").cidrMatch("2001:db8::1")

  test "IPv6 membership":
    let r = parseCidr("2001:db8::/32")
    check r.cidrMatch("2001:db8::1")
    check r.cidrMatch("2001:db8:ffff::9")
    check not r.cidrMatch("2001:db9::1")

  test "the families never mix":
    # Silently treating an IPv4 address as inside an IPv6 range would make a
    # rule mean something its author did not write.
    check not parseCidr("::/0").cidrMatch("10.0.0.1")
    check not parseCidr("0.0.0.0/0").cidrMatch("::1")

  test "a value that is not an address simply does not match":
    check not parseCidr("10.0.0.0/8").cidrMatch("")
    check not parseCidr("10.0.0.0/8").cidrMatch("localhost")
