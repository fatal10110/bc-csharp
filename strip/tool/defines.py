"""Define sets for the closure builds (STRIP_PLAN_V2.md §4, issue #6).

- ``parse_unity_defines``: ``strip/unity-defines.txt`` -> {set name: [defines]}. Section names are
  generic; the file holds the captured Unity sets ``[netstandard21]``/``[netframework]`` (#29, #30).
- ``tfm_for_set``: ``netframework`` builds against net471 reference assemblies, every other set
  against netstandard2.1.
- ``render_props``: the generated Closure.props (TargetFramework, DefineConstants, Compile items).
  Defines go through a file because ``-p:DefineConstants=a;b`` fails with MSB1006.
- ``csc_defines`` / ``check_defines``: the binlog assertion set(csc /define:) == captured set,
  ignoring empty entries.
- ``debug_variants``: the DEBUG build of #58 (Unity Editor and Development builds), derived from a
  captured set; build.py builds it, the closure does not see it.
- ``tested_symbols`` / ``check_tested_symbols``: no captured set defines a symbol that a kept file tests
  in ``#if``, except ``EXPECTED_TESTED_SYMBOLS`` (#84; a closure.py fail check).
- ``uncompiled_branches`` / ``check_root_branches``: every ``#if`` branch of a root is compiled by a captured
  set, so the closure sees the Bouncy Castle calls in it (#84; a closure.py fail check).
- ``roots_for_set``: the roots a set compiles; the net471 set swaps ``NET471_EXCLUDED_ROOTS`` for
  ``NET471_ONLY_ROOTS`` (#75).
"""

import os
import re
from xml.sax.saxutils import escape

NETFRAMEWORK_SET = "netframework"
NETFRAMEWORK_TFM = "net471"
NETSTANDARD_TFM = "netstandard2.1"

# Symbols the SDK adds on its own; any of them in a csc command line that the set does not list is
# leakage (configuration defines, TRACE, or a -c Strip configuration).
LEAK_SUSPECTS = ("DEBUG", "RELEASE", "STRIP", "TRACE")

# #58: Unity defines DEBUG for every Editor compile and for Development player builds; the Editor
# rsp of TurboHTTP.Transport.BouncyCastle also has TRACE (unity-defines.txt header). The file stays
# the unedited player capture: the variant is derived here, as the captured set plus these symbols,
# for build.py only (builds 3a/3c/consumer and the smoke hook). closure.py never reads it, so the
# kept file list and the budget stay those of the captured sets.
EDITOR_DEFINES = ("DEBUG", "TRACE")
DEBUG_VARIANTS = {"netstandard21_debug": "netstandard21"}  # variant set -> captured set

# #84: symbols a captured set may define although a kept file tests them in #if. A symbol goes in only after
# the branches it switches on were reviewed for Unity (E13), with the reason next to it. Empty: every captured
# set compiles the same code. DEBUG does not belong here: only the derived DEBUG_VARIANTS define it.
EXPECTED_TESTED_SYMBOLS = frozenset()

_SECTION = re.compile(r"^\[([A-Za-z0-9_.-]+)\]$")
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONDITION = re.compile(r"^\s*#\s*(?:if|elif)\b([^/]*)")  # a directive takes no comment but a trailing //
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DIRECTIVE = re.compile(r"^\s*#\s*(if|elif|else|endif|define|undef)\b(.*)")
_CONDITION_TOKEN = re.compile(r"\s*(&&|\|\||==|!=|[!()]|[^\W\d]\w*)")
_CSC_LINE = re.compile(r"\bcsc(?:\.dll|\.exe)?\b.*\s[/-]noconfig\b", re.I)
_DEFINE_SWITCH = re.compile(r"""(?:^|[\s"])[/-]d(?:efine)?:("[^"]*"|[^\s"]+)""")


class DefineError(Exception):
    pass


def split_defines(value):
    """Split a DefineConstants value on ';' and ','; empty entries are dropped."""
    return [d.strip() for d in re.split(r"[;,]", value) if d.strip()]


def parse_unity_defines(text):
    """Parse unity-defines.txt: '[set]' headers, one DefineConstants line per set, '#' comments."""
    sets = {}
    current = None
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _SECTION.match(line)
        if m:
            current = m.group(1)
            if current in sets:
                raise DefineError(f"line {no}: duplicate set [{current}]")
            sets[current] = None
            continue
        if current is None:
            raise DefineError(f"line {no}: defines outside a [set] section")
        if sets[current] is not None:
            raise DefineError(f"line {no}: [{current}] has more than one DefineConstants line")
        defines = split_defines(line)
        bad = [d for d in defines if not _SYMBOL.match(d)]
        if bad:
            raise DefineError(f"line {no}: invalid symbol(s) {bad} in [{current}]")
        if len(set(defines)) != len(defines):
            raise DefineError(f"line {no}: duplicate symbol in [{current}]")
        sets[current] = defines
    empty = [name for name, defines in sets.items() if defines is None]
    if empty:
        raise DefineError(f"set(s) without a DefineConstants line: {empty}")
    if not sets:
        raise DefineError("no define sets")
    return sets


def load_unity_defines(path):
    with open(path, encoding="utf-8") as f:
        return parse_unity_defines(f.read())


def tfm_for_set(name):
    return NETFRAMEWORK_TFM if name == NETFRAMEWORK_SET else NETSTANDARD_TFM


# #75: turboHTTP's BouncyCastleTlsStream.cs overrides Stream.ReadAsync(Memory<byte>, ..) and
# WriteAsync(ReadOnlyMemory<byte>, ..) and uses ValueTask. Unity's Mono BCL has them at the .NET Framework
# API level (NET_Unity_4_8), the net471 reference assemblies the [netframework] set builds against do not
# (CS0246 Memory<>/ValueTask), so that set compiles BouncyCastleTlsStream.net471.cs instead: a stand-in with
# the members BouncyCastleTlsProvider.cs uses, so the other consumer files still compile there. The real
# stream's Bouncy Castle surface is TlsClientProtocol's non-blocking members, which have no #if, so the
# netstandard2.1 sets check it. Packages that add Memory<> and ValueTask do not replace the stand-in: they cannot
# add the virtual members to Stream (CS0115). Probed reference sets: strip/journal/2026-12-netframework-consumer-refs.md
# (#92).
NET471_EXCLUDED_ROOTS = frozenset({"BouncyCastleTlsStream.cs"})
NET471_ONLY_ROOTS = frozenset({"BouncyCastleTlsStream.net471.cs"})


def roots_for_set(name, root_files):
    """The root files set `name` compiles: the net471 set drops NET471_EXCLUDED_ROOTS, every other set
    drops NET471_ONLY_ROOTS."""
    drop = NET471_EXCLUDED_ROOTS if tfm_for_set(name) == NETFRAMEWORK_TFM else NET471_ONLY_ROOTS
    return [f for f in root_files if os.path.basename(f) not in drop]


def debug_variants(sets):
    """{variant: captured defines + EDITOR_DEFINES} for every DEBUG variant whose captured set is in sets."""
    out = {}
    for variant, captured in DEBUG_VARIANTS.items():
        if captured in sets:
            defines = list(sets[captured])
            out[variant] = defines + [d for d in EDITOR_DEFINES if d not in defines]
    return out


def tested_symbols(texts):
    """{symbol: [files]} for every symbol the #if/#elif conditions of `texts` ({file: C# text}) name, negated
    ones and conditions inside inactive branches included. A condition inside a block comment counts too:
    the gate then asks for a review it did not need, and cannot miss one it did."""
    out = {}
    for name, text in sorted(texts.items()):
        found = set()
        for line in text.splitlines():
            m = _CONDITION.match(line)
            if m:
                found.update(_IDENTIFIER.findall(m.group(1)))
        for symbol in found - {"true", "false"}:
            out.setdefault(symbol, []).append(name)
    return dict(sorted(out.items()))


def check_tested_symbols(sets, tested, expected=EXPECTED_TESTED_SYMBOLS):
    """One message per symbol a captured set ({set: [defines]}) defines and a kept file tests (`tested`, from
    tested_symbols), unless it is expected."""
    problems = []
    for name, defines in sets.items():
        for symbol in sorted((set(defines) & set(tested)) - set(expected)):
            files = tested[symbol]
            more = f" and {len(files) - 3} more" if len(files) > 3 else ""
            if symbol in LEAK_SUSPECTS:
                advice = "capture the set again from a player build that is not a Development build"
            else:
                advice = "review the code it switches, then list it in EXPECTED_TESTED_SYMBOLS, strip/tool/defines.py"
            problems.append(
                f"[{name}] defines {symbol}, which kept files test in #if: {', '.join(files[:3])}{more} ({advice})"
            )
    return problems


def evaluate_condition(condition, defines):
    """The value of a C# #if/#elif condition when exactly `defines` are defined; DefineError if it does not parse."""
    text = condition.split("//")[0].rstrip()
    tokens, pos = [], 0
    while pos < len(text):
        m = _CONDITION_TOKEN.match(text, pos)
        if not m:
            raise DefineError(f"cannot parse the condition '{text.strip()}'")
        tokens.append(m.group(1))
        pos = m.end()
    tokens.append(None)  # end of the condition

    def accept(*wanted):
        return tokens.pop(0) if tokens[0] in wanted else None

    def either():
        value = both()
        while accept("||"):
            value = both() or value
        return value

    def both():
        value = equality()
        while accept("&&"):
            value = equality() and value
        return value

    def equality():
        value = unary()
        while operator := accept("==", "!="):
            value = (value == unary()) == (operator == "==")
        return value

    def unary():
        if accept("!"):
            return not unary()
        if accept("("):
            value = either()
            if not accept(")"):
                raise DefineError(f"cannot parse the condition '{text.strip()}'")
            return value
        if tokens[0] is None or not _SYMBOL.match(tokens[0]):
            raise DefineError(f"cannot parse the condition '{text.strip()}'")
        symbol = tokens.pop(0)
        return symbol == "true" or (symbol != "false" and symbol in defines)

    result = either()
    if tokens != [None]:
        raise DefineError(f"cannot parse the condition '{text.strip()}'")
    return result


def uncompiled_branches(text, sets):
    """[(line, directive)] for every #if/#elif/#else branch of a C# file that none of `sets` ({set: defines})
    compiles; the branches nested in one are not listed again. DefineError when the directives cannot be followed:
    unbalanced, a condition that does not parse, or a #define/#undef, which changes the symbols for one file.
    Directives are read from the raw text, so one inside a block comment counts too."""
    found = []
    enclosing = []  # per open #if: [sets that compile the code around it, sets that took none of its branches yet]
    active = set(sets)  # the sets that compile the current line
    for no, line in enumerate(text.splitlines(), 1):
        m = _DIRECTIVE.match(line)
        if not m:
            continue
        keyword, condition = m.groups()
        if keyword in ("define", "undef"):
            raise DefineError(f"line {no}: #{keyword} is not supported here")
        if keyword == "if":
            enclosing.append([active, active])
        elif not enclosing:
            raise DefineError(f"line {no}: #{keyword} without #if")
        around, left = enclosing[-1]
        if keyword == "endif":
            enclosing.pop()
            active = around
            continue
        active = left if keyword == "else" else {s for s in left if evaluate_condition(condition, sets[s])}
        enclosing[-1][1] = left - active
        if not active and (around or len(enclosing) == 1):
            found.append((no, line.strip()))
    if enclosing:
        raise DefineError("#if without #endif")
    return found


def check_root_branches(sets, roots):
    """One message per #if branch of a root ({file: C# text}) that no captured set ({set: [defines]}) compiles,
    counting only the sets that have the file in their build (roots_for_set)."""
    problems = []
    for name, text in sorted(roots.items()):
        compiled_by = {s: defines for s, defines in sets.items() if roots_for_set(s, [name])}
        try:
            branches = uncompiled_branches(text, compiled_by)
        except DefineError as e:
            problems.append(f"{name}: cannot tell which #if branches the captured sets compile: {e}")
            continue
        for no, directive in branches:
            problems.append(
                f"{name}:{no}: no captured set compiles the branch '{directive}', so the closure does not see its "
                "Bouncy Castle calls (capture a define set that does, strip/unity-defines.txt)"
            )
    return problems


def _msbuild_escape(value):
    # MSBuild item specs treat %, $, @, ', ; specially; escape them as %XX.
    return "".join(f"%{ord(c):02X}" if c in "%$@';" else c for c in value)


def render_props(tfm, defines, compile_files):
    """Closure.props: exactly these defines (assigned, not appended) and these Compile items."""
    lines = [
        "<Project>",
        "  <PropertyGroup>",
        f"    <TargetFramework>{escape(tfm)}</TargetFramework>",
        f"    <DefineConstants>{escape(';'.join(defines))}</DefineConstants>",
        "  </PropertyGroup>",
        "  <ItemGroup>",
    ]
    for path in compile_files:
        lines.append(f'    <Compile Include="{escape(_msbuild_escape(path), {chr(34): "&quot;"})}" />')
    lines += ["  </ItemGroup>", "</Project>", ""]
    return "\n".join(lines)


def csc_defines(log_text):
    """The /define: set of the csc invocation(s) in a build log (binlog replayed to text).

    Raises DefineError when the log holds no csc command line: an assertion against a build that
    did not compile would pass vacuously.
    """
    found = False
    result = set()
    for line in log_text.splitlines():
        if not _CSC_LINE.search(line):
            continue
        found = True
        for m in _DEFINE_SWITCH.finditer(line):
            result.update(split_defines(m.group(1).strip('"')))
    if not found:
        raise DefineError("no csc command line in the build log (CoreCompile skipped?)")
    return result


def check_defines(name, expected, actual):
    """[] when set(actual) == set(expected) (empty entries ignored), else one message per problem."""
    expected = set(d for d in expected if d)
    actual = set(d for d in actual if d)
    problems = []
    extra = sorted(actual - expected)
    missing = sorted(expected - actual)
    if extra:
        leaks = [d for d in extra if d in LEAK_SUSPECTS]
        note = f" (leakage: {leaks})" if leaks else ""
        problems.append(f"[{name}] csc got defines not in the set: {extra}{note}")
    if missing:
        problems.append(f"[{name}] csc is missing defines of the set: {missing}")
    return problems
