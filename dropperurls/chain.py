"""Shell statement analysis for heuristics 3 and 6. No AssemblyLine imports.

Both heuristics ask what a script does with a download, which a regex over the raw text cannot
answer without matching comments, prose and quoted strings. The script is split into statements
the way a shell does (quotes, comments, here-documents, line continuations, `;` `&&` `||` `|`),
and only a statement's command position counts.

Heuristic 3 (chain): the file a wget, curl, tftp or ftpget command writes is made executable,
executed and removed, all by the same name.
Heuristic 6 (direct execution): a download command that writes to stdout is piped to an
interpreter or substituted into one (`curl ... | sh`, `bash -c "$(curl ...)"`).
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlparse

from dropperurls.analysis import IFS_RE, UNRESOLVED, decoded_layers, expand, variable_values

# ---- Splitting a script into statements ---------------------------------------------------

_WORD = rb"""(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s;&|"'\\]|["'])+"""
# In order: a comment, a redirection that contains `&` (2>&1, &>), a separator, a word.
_TOKEN_RE = re.compile(rb"(?<![^\s;&|])#[^\n]*|(\d*[<>]+&\d*-?|&>>?)|(\|\||&&|[|&;\n])|(" + _WORD + rb")")
_CONTINUATION_RE = re.compile(rb"\\\r?\n")
_HEREDOC_RE = re.compile(rb"(?<!<)<<(?!<)-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
_ESCAPE_OR_QUOTE_RE = re.compile(rb"""\\(.)|["']""", re.DOTALL)
_BRACED_VAR_RE = re.compile(rb"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ASSIGNMENT_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*=")
_REDIRECT_RE = re.compile(rb"(\d*)(>>?|<(?!\())(?!&)(.*)", re.DOTALL)  # descriptor, operator, target
_DESCRIPTOR_REDIRECT_RE = re.compile(rb"\d*[<>]+&\d*-?|&>>?")
_POSITIONAL_RE = re.compile(rb"\$(?:\d+|[@*#?!$-])")

Statement = tuple[list[bytes], bytes]  # plain words, separator that follows


def _prepare(data: bytes) -> bytes:
    """Join continued lines and drop here-document bodies (prose, not commands)."""
    data = _CONTINUATION_RE.sub(b" ", data)
    if b"<<" not in data:
        return data
    kept: list[bytes] = []
    terminator: bytes | None = None
    for line in data.split(b"\n"):
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        kept.append(line)
        match = _HEREDOC_RE.search(line)
        if match:
            terminator = match.group(2)
    return b"\n".join(kept)


def _plain(word: bytes) -> bytes:
    """A word without its quotes and escapes; ${name} written as $name."""
    if b"\\" in word or b'"' in word or b"'" in word:
        word = _ESCAPE_OR_QUOTE_RE.sub(lambda m: m.group(1) or b"", word)
    return _BRACED_VAR_RE.sub(rb"$\1", word) if b"${" in word else word


@lru_cache(maxsize=8)  # chain_flags and executed_downloads read the same views
def statements(data: bytes) -> list[Statement]:
    """Statements of a script as (words, separator). Comments never produce words; a newline
    straight after `|`, `&&` or `||` continues the statement. Callers must not modify the result."""
    out: list[Statement] = []
    words: list[bytes] = []
    last = b""
    for m in _TOKEN_RE.finditer(_prepare(data)):
        redirect, sep, word = m.group(1), m.group(2), m.group(3)
        if word is not None:
            words.append(_plain(word))
        elif redirect is not None:
            words.append(redirect)
        elif sep is not None:
            if sep == b"\n" and not words and last in (b"|", b"&&", b"||"):
                continue
            if words:
                out.append((words, sep))
            words = []
            last = sep
    if words:
        out.append((words, b""))
    return out


_KEYWORDS = {b"then", b"do", b"else", b"elif", b"if", b"while", b"until", b"!", b"time", b"nohup", b"exec",
             b"command", b"builtin", b"setsid", b"busybox"}
_SUDO_WITH_ARGUMENT = {b"-u", b"-g", b"-h", b"-p", b"-C", b"-r", b"-t", b"-U"}


def command_of(words: list[bytes]) -> tuple[bytes, list[bytes]]:
    """(command word, arguments) once keywords, sudo/env prefixes and NAME=value are skipped.
    The command word is empty for a statement that has none."""
    i = 0
    while i < len(words):
        word = words[i].lstrip(b"({")
        if b"(" not in word:
            word = word.rstrip(b")")  # (curl url | sh) leaves the parenthesis on the last word
        i += 1
        if not word or word in _KEYWORDS or _ASSIGNMENT_RE.match(word):
            continue
        if word in (b"sudo", b"doas"):
            while i < len(words) and words[i].startswith(b"-"):
                i += 2 if words[i] in _SUDO_WITH_ARGUMENT else 1
            continue
        if word == b"env":
            while i < len(words) and (words[i].startswith(b"-") or _ASSIGNMENT_RE.match(words[i])):
                i += 1
            continue
        return word, words[i:]
    return b"", []


def _name(command: bytes) -> bytes:
    return command.rsplit(b"/", 1)[-1]


MAX_SUBSTITUTION_WORDS = 64


def _join_substitutions(args: list[bytes]) -> list[bytes]:
    """`$(curl -s url)` and `<(curl -s url)` written without quotes arrive as several words."""
    out: list[bytes] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith((b"$(", b"<(")):
            depth = arg.count(b"(") - arg.count(b")")
            joined = 1
            while depth > 0 and i + 1 < len(args) and joined < MAX_SUBSTITUTION_WORDS:
                i += 1
                joined += 1
                arg += b" " + args[i]
                depth += args[i].count(b"(") - args[i].count(b")")
        out.append(arg)
        i += 1
    return out


# ---- What a download command writes ---------------------------------------------------------

_WGET_ARGUMENT = {b"-O", b"-o", b"-a", b"-P", b"-t", b"-T", b"-U", b"-e", b"-i", b"-w", b"-l", b"-Q", b"-B",
                  b"-D", b"-I", b"-X", b"-A", b"-R"}
_CURL_ARGUMENT = {b"-o", b"-H", b"-d", b"-X", b"-A", b"-e", b"-u", b"-x", b"-m", b"-w", b"-b", b"-c", b"-T",
                  b"-F", b"-K", b"-r", b"-y", b"-Y", b"-z", b"-E", b"-U", b"-C"}
_CURL_LONG_ARGUMENT = {b"--header", b"--data", b"--data-raw", b"--data-binary", b"--user", b"--proxy",
                       b"--max-time", b"--connect-timeout", b"--retry", b"--retry-delay", b"--user-agent",
                       b"--request", b"--cookie", b"--cacert", b"--cert", b"--key", b"--referer", b"--form",
                       b"--proto", b"--range", b"--limit-rate", b"--output-dir", b"--resolve"}


@dataclass
class Fetch:
    tool: bytes
    urls: list[bytes]
    outputs: list[bytes]  # files named with -O / -o / > / -l
    remote_name: bool  # curl -O: the file is named after the URL
    stdout: bool  # the content goes to stdout


def _without_redirects(args: list[bytes]) -> tuple[list[bytes], list[bytes]]:
    """Arguments minus redirections, and the files they write (`> out`, `>out`, `>> out`).
    Redirections of stderr, descriptors and /dev/null write nothing worth naming."""
    clean: list[bytes] = []
    targets: list[bytes] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if _DESCRIPTOR_REDIRECT_RE.fullmatch(arg):
            i += arg.startswith(b"&>")  # &> FILE
            continue
        m = _REDIRECT_RE.fullmatch(arg)
        if m is None:
            clean.append(arg)
            continue
        target = m.group(3)
        if not target and i < len(args):
            target = args[i]
            i += 1
        if m.group(2).startswith(b">") and m.group(1) in (b"", b"1") and target not in (b"", b"/dev/null"):
            targets.append(target)
    return clean, targets


def parse_fetch(tool: bytes, args: list[bytes]) -> Fetch:
    """What wget, curl, tftp or ftpget is told to fetch and where it writes it."""
    args, redirected = _without_redirects(args)
    urls: list[bytes] = []
    outputs: list[bytes] = []
    remote_name = False
    takes = _WGET_ARGUMENT if tool == b"wget" else _CURL_ARGUMENT if tool == b"curl" else set()
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg.startswith(b"--"):
            key, eq, value = arg.partition(b"=")
            if not eq and key in (b"--output-document", b"--output", b"--url") and i < len(args):
                value = args[i]
                i += 1
            if key in (b"--output-document", b"--output"):
                outputs.append(value)
            elif key == b"--url":
                urls.append(value)
            elif key in (b"--remote-name", b"--remote-name-all"):
                remote_name = True
            elif not eq and key in _CURL_LONG_ARGUMENT:
                i += 1
        elif arg.startswith(b"-") and len(arg) > 1:
            for j in range(1, len(arg)):
                flag = b"-" + arg[j:j + 1]
                if tool == b"curl" and flag == b"-O":
                    remote_name = True
                if flag in takes:
                    value = arg[j + 1:]
                    if not value and i < len(args):
                        value = args[i]
                        i += 1
                    if (tool == b"wget" and flag == b"-O") or (tool == b"curl" and flag == b"-o"):
                        outputs.append(value)
                    elif tool == b"tftp" and flag in (b"-l", b"-r"):
                        outputs.append(value)
                    break
        else:
            urls.append(arg)
    if tool == b"tftp":
        outputs = _tftp_outputs(args)
    elif tool == b"ftpget":
        urls, outputs = [], _ftpget_outputs(args)
    outputs.extend(redirected)
    stdout = False
    if tool == b"curl":
        stdout = not outputs and not remote_name
    elif tool == b"wget":
        stdout = any(o in (b"-", b"/dev/stdout") for o in outputs) and not redirected
    outputs = [o for o in outputs if o not in (b"-", b"/dev/stdout")]
    return Fetch(tool, urls, outputs, remote_name, stdout)


def _tftp_outputs(args: list[bytes]) -> list[bytes]:
    """tftp -g -r REMOTE [-l LOCAL] HOST, and tftp HOST -c get REMOTE [LOCAL]."""
    local = remote = b""
    for i, arg in enumerate(args[:-1]):
        if arg == b"-l":
            local = args[i + 1]
        elif arg == b"-r":
            remote = args[i + 1]
        elif arg == b"get" and i > 0 and args[i - 1] == b"-c":
            remote = args[i + 1]
            local = args[i + 2] if i + 2 < len(args) else b""
    name = local or remote
    return [name] if name else []


def _ftpget_outputs(args: list[bytes]) -> list[bytes]:
    """ftpget [options] HOST [LOCAL] REMOTE."""
    positional: list[bytes] = []
    i = 0
    while i < len(args):
        if args[i] in (b"-u", b"-p", b"-P"):
            i += 2
        elif args[i].startswith(b"-"):
            i += 1
        else:
            positional.append(args[i])
            i += 1
    if len(positional) >= 3:
        return [positional[1]]
    return [positional[1].rsplit(b"/", 1)[-1]] if len(positional) == 2 else []


def _url_basename(url: bytes) -> bytes:
    """The file name curl -O and wget give a download: the last path segment without the query."""
    if b"://" in url:
        path = urlparse(url.decode("utf-8", "replace")).path.encode()
    else:
        path = url.split(b"?", 1)[0].split(b"#", 1)[0]
        path = path.split(b"/", 1)[1] if b"/" in path else b""
    return path.rsplit(b"/", 1)[-1]


def _normal(name: bytes) -> bytes:
    """A file name as comparable text: no ./ prefix, trailing slash or closing parenthesis."""
    name = name.strip()
    while name.startswith(b"./"):
        name = name[2:]
    return name.rstrip(b"/)") if len(name) > 1 else name


def _usable(name: bytes) -> bool:
    """False for names that say nothing about a file: empty, device nodes, $1, $@ and the like."""
    return bool(name) and name not in (b".", b"..") and not name.startswith(b"/dev/") \
        and _POSITIONAL_RE.fullmatch(name) is None and UNRESOLVED not in name


FETCHERS = {b"wget", b"curl", b"tftp", b"ftpget"}


def downloaded_names(fetch: Fetch, values: dict[bytes, list[bytes]]) -> set[bytes]:
    """File names a download command creates, as written in the script."""
    names = {_normal(output) for output in fetch.outputs}
    if not fetch.outputs and not fetch.stdout and (fetch.remote_name or fetch.tool == b"wget"):
        for url in fetch.urls:
            if url.startswith((b"/", b"-")):
                continue  # a path or option left over, not a URL
            candidates = [url]
            if b"$" in url:
                candidates = [v for v in expand(url, values) if UNRESOLVED not in v] + [url]
            names |= {_normal(_url_basename(c)) for c in candidates}
    return {name for name in names if _usable(name)}


# ---- Heuristic 3: the chain on one downloaded file --------------------------------------

_SHELLS = {b"sh", b"bash", b"dash", b"ash", b"zsh", b"ksh"}
_SCRIPT_INTERPRETER_RE = re.compile(rb"python[0-9.]*|perl|ruby|php")
_OCTAL_MODE_RE = re.compile(rb"[0-7]{3,4}")
_SYMBOLIC_MODE_RE = re.compile(rb"[ugoa]*[-+=][rwxXst]*(?:,[ugoa]*[-+=][rwxXst]*)*")


def _is_interpreter(name: bytes) -> bool:
    return name in _SHELLS or _SCRIPT_INTERPRETER_RE.fullmatch(name) is not None


def _executable_mode(mode: bytes) -> bool:
    """A chmod mode that sets an execute bit: octal with an odd digit, or a `+x` / `=x` clause."""
    if _OCTAL_MODE_RE.fullmatch(mode):
        return any(int(digit) & 1 for digit in mode[-3:].decode())
    if _SYMBOLIC_MODE_RE.fullmatch(mode) is None:
        return False
    for clause in mode.split(b","):
        who_stripped = clause.lstrip(b"ugoa")
        if who_stripped[:1] in (b"+", b"=") and b"x" in who_stripped.lower():
            return True
    return False


class _Downloaded:
    """The file names that download commands write. A bare name also matches the same file name
    under a directory (`wget -P /tmp u/x; chmod +x /tmp/x`), but two different directories do
    not match."""

    def __init__(self) -> None:
        self.names: set[bytes] = set()
        self._bare: set[bytes] = set()  # names without a directory
        self._in_directory: set[bytes] = set()  # file names of the names that have one

    def add(self, names: set[bytes]) -> None:
        self.names |= names
        for name in names:
            if b"/" in name:
                self._in_directory.add(name.rsplit(b"/", 1)[-1])
            else:
                self._bare.add(name)

    def has(self, name: bytes) -> bool:
        name = _normal(name)
        if not _usable(name):
            return False
        if name in self.names:
            return True
        if b"/" in name:
            return name.rsplit(b"/", 1)[-1] in self._bare
        return name in self._in_directory


def _script_argument(args: list[bytes]) -> bytes | None:
    """The script an interpreter runs from its arguments: its first operand, unless inline code
    (-c) comes first."""
    for arg in args:
        if not arg.startswith(b"-"):
            return arg
        if not arg.startswith(b"--") and b"c" in arg[1:]:
            return None
    return None


def _view_commands(view: bytes) -> list[tuple[bytes, list[bytes]]]:
    out = []
    for words, _ in statements(view):
        command, args = command_of(words)
        if command:
            out.append((command, args))
    return out


MAX_FETCH_COMMANDS = 2000  # download commands examined per script; keeps hostile scripts cheap


def chain_flags(data: bytes) -> dict[str, bool]:
    """Whether the script makes a downloaded file executable (`chmod`, `chmod_777`), runs it
    (`execute`) and removes it (`delete`). Each step must name a file that wget, curl, tftp or
    ftpget writes. The script, `${IFS}` read as a space, and every decoded layer are examined."""
    spaced = IFS_RE.sub(b" ", data)
    parsed = []
    downloaded = _Downloaded()
    fetches = 0
    for view in (spaced, *decoded_layers(spaced)):
        commands = _view_commands(view)
        values = variable_values(view)
        for command, args in commands:
            if _name(command) in FETCHERS and fetches < MAX_FETCH_COMMANDS:
                fetches += 1
                downloaded.add(downloaded_names(parse_fetch(_name(command), args), values))
        parsed.append(commands)
    flags = {"chmod": False, "chmod_777": False, "execute": False, "delete": False}
    if not downloaded.names:
        return flags
    for commands in parsed:
        for command, args in commands:
            name = _name(command)
            operands = [a for a in args if not a.startswith(b"-")]
            if name == b"chmod" and len(operands) >= 2 and _executable_mode(operands[0]):
                if any(downloaded.has(target) for target in operands[1:]):
                    flags["chmod"] = True
                    flags["chmod_777"] |= operands[0] in (b"777", b"0777")
            elif name in (b"rm", b"unlink"):
                flags["delete"] |= any(downloaded.has(target) for target in operands)
            elif _is_interpreter(name):
                script = _script_argument(args)
                flags["execute"] |= script is not None and downloaded.has(script)
            elif name in (b"source", b"."):
                flags["execute"] |= bool(operands) and downloaded.has(operands[0])
            else:
                flags["execute"] |= downloaded.has(command)
    return flags


# ---- Heuristic 6: downloaded content executed directly ---------------------------------

MAX_NESTING = 2


def _reads_stdin_as_code(name: bytes, args: list[bytes]) -> bool:
    """An interpreter that will run what arrives on stdin: no script file and no inline code."""
    if not _is_interpreter(name):
        return False
    reads_stdin = False
    for arg in args:
        if arg == b"--":
            continue
        if arg == b"-s" or arg == b"-":
            reads_stdin = True
        elif not arg.startswith(b"-"):
            return reads_stdin
        elif not arg.startswith(b"--"):
            letters = arg[1:]
            if name in _SHELLS and b"c" in letters:
                return False
            if name not in _SHELLS and (b"c" in letters or b"m" in letters or b"e" in letters or b"E" in letters):
                return False
            reads_stdin = reads_stdin or b"s" in letters
    return True


def _substituted(arg: bytes) -> bytes | None:
    """The command inside `$(...)`, `<(...)` or backticks, else None."""
    if arg.startswith((b"$(", b"<(")):
        return arg[2:].rsplit(b")", 1)[0]
    if arg.startswith(b"`"):
        return arg[1:].rstrip(b"`")
    return None


def _writes_to_stdout(command: bytes, args: list[bytes]) -> bool:
    name = _name(command)
    return name in (b"wget", b"curl") and parse_fetch(name, args).stdout


def _substitutes_download(arg: bytes) -> bool:
    inner = _substituted(arg)
    if inner is None:
        return False
    for words, _ in statements(inner):
        command, args = command_of(words)
        if command and _writes_to_stdout(command, args):
            return True
    return False


def _count_executed(view: bytes, depth: int = 0) -> int:
    """Download commands in this text whose output an interpreter runs."""
    count = 0
    carried = False  # the previous statement is a download that pipes into this one
    for words, sep in statements(view):
        command, args = command_of(words)
        name = _name(command)
        args = _join_substitutions(args)
        if carried and _reads_stdin_as_code(name, args):
            count += 1
        elif name in _SHELLS or name in (b"eval", b"source", b"."):
            count += _runs_substitution(name, args, depth)
        download = bool(command) and _writes_to_stdout(command, args)
        carried = (carried or download) and sep == b"|"
    return count


def _runs_substitution(name: bytes, args: list[bytes], depth: int) -> int:
    """`eval "$(curl ...)"`, `source <(curl ...)`, `bash <(curl ...)` and `bash -c "$(curl ...)"`.
    The command string of `sh -c "curl ... | sh"` is read as a script."""
    if name == b"eval":
        return int(any(_substitutes_download(arg) for arg in args))
    if name in (b"source", b"."):
        return int(bool(args) and _substitutes_download(args[0]))
    for i, arg in enumerate(args):
        if not arg.startswith(b"-"):
            return int(_substitutes_download(arg))  # the first operand is the script
        if not arg.startswith(b"--") and b"c" in arg[1:]:
            if i + 1 >= len(args):
                return 0
            payload = args[i + 1]
            if _substitutes_download(payload):
                return 1
            return _count_executed(payload, depth + 1) if depth < MAX_NESTING else 0
    return 0


def executed_downloads(data: bytes) -> int:
    """How many download commands feed an interpreter directly. The script, `${IFS}` read as a
    space and every decoded layer are examined; the largest count of one view is returned."""
    spaced = IFS_RE.sub(b" ", data)
    return max(_count_executed(view) for view in (spaced, *decoded_layers(spaced)))
