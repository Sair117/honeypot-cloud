"""MITRE ATT&CK tagging by plain rules (plan.md, "ATT&CK tagging").

Everything here is pure Python with no AWS, so it can be tested and reviewed
on its own. handler.py feeds it a session's events and stores the results.

Why rules and not AI: the attacker writes every command we analyse, so
anything that leads to an automatic action (scores, the blocklist) must be
predictable and impossible to talk into a different answer.

Safety (conventions.md, "Handling attacker data"):
- Only the first MAX_INPUT (4 KB) of each command is ever matched.
- Every pattern avoids nested unbounded repeats, so no input can make it
  backtrack for long (ReDoS). The tests check every rule, statically and by
  timing it on hostile inputs; CI must keep running them.
- Commands are only matched and copied, never run or interpreted.

Adding a rule: add a Rule to COMMAND_RULES with at least one positive and one
negative example in tests/test_rules.py, and run the tests.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

MAX_INPUT = 4096  # bytes of each command we look at
MAX_EVIDENCE = 256  # characters of the matching command kept as evidence
MAX_PATTERN = 512  # characters of a normalized unmatched command

# Points per technique by severity, for the session score's 25-point
# "attack techniques" part (plan.md, "Scoring"). Proposed by Member 2 for
# data contract section 10; the scorer caps the total at TECHNIQUES_CAP.
SEVERITY_POINTS = {"low": 2, "medium": 5, "high": 10}
TECHNIQUES_CAP = 25

# Tagged, but worth no technique points: the session score already gives a
# successful login its own 15 points, so T1078 would count it twice
# (review of #27).
UNSCORED = frozenset({"T1078"})

# Brute force: this many failed logins in one session or more.
BRUTE_FORCE_MIN_FAILURES = 5


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    tactic: str
    severity: str
    pattern: re.Pattern[str]


def _rule(
    technique_id: str,
    name: str,
    tactic: str,
    severity: str,
    pattern: str,
    flags: int = 0,
) -> Rule:
    return Rule(technique_id, name, tactic, severity, re.compile(pattern, flags))


# A command name only counts as a whole word: not part of a longer word or a
# file name, though it may follow a directory (/usr/bin/wget). (?<!...) and
# (?!...) are fixed-width, so they're cheap.
_START = r"(?<![\w.-])"
_END = r"(?![\w./-])"

# One rule per technique. A technique may have several alternatives in its
# pattern; the first command that matches becomes its evidence.
COMMAND_RULES: tuple[Rule, ...] = (
    # --- Discovery ---------------------------------------------------------
    _rule(
        "T1082",
        "System Information Discovery",
        "discovery",
        "low",
        _START
        + r"(?:uname|lscpu|nproc|lspci|dmidecode|hostnamectl)"
        + _END
        + r"|/proc/(?:cpuinfo|meminfo|version)\b"
        + r"|/etc/(?:os-release|issue|lsb-release)\b"
        + r"|"
        + _START
        + r"(?:free|df)\s+-",
    ),
    _rule(
        "T1033",
        "System Owner/User Discovery",
        "discovery",
        "low",
        _START + r"(?:whoami|id|who|lastlog)" + _END,
    ),
    _rule(
        "T1057",
        "Process Discovery",
        "discovery",
        "low",
        _START + r"(?:ps|top|pgrep|pstree)" + _END,
    ),
    _rule(
        "T1016",
        "System Network Configuration Discovery",
        "discovery",
        "low",
        _START
        + r"(?:ifconfig|iwconfig|arp|route)"
        + _END
        + r"|"
        + _START
        + r"ip\s+(?:a|addr|address|r|route|link)"
        + _END
        + r"|/etc/resolv\.conf\b",
    ),
    _rule(
        "T1049",
        "System Network Connections Discovery",
        "discovery",
        "low",
        _START + r"(?:netstat|ss)" + _END,
    ),
    _rule(
        "T1083",
        "File and Directory Discovery",
        "discovery",
        "low",
        _START + r"(?:ls|find|locate|tree)" + _END,
    ),
    _rule(
        "T1087.001",
        "Account Discovery: Local Account",
        "discovery",
        "low",
        r"/etc/(?:passwd|group)\b|" + _START + r"getent\s+passwd\b",
    ),
    # --- Credential access -------------------------------------------------
    _rule(
        "T1003.008",
        "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "credential-access",
        "high",
        r"/etc/g?shadow\b",
    ),
    # --- Command and control -----------------------------------------------
    _rule(
        "T1105",
        "Ingress Tool Transfer",
        "command-and-control",
        "high",
        _START
        + r"(?:wget|curl|tftp|ftpget|lwp-download)"
        + _END
        + r"|"
        + _START
        + r"scp\s",
    ),
    # --- Execution ---------------------------------------------------------
    _rule(
        "T1059.004",
        "Command and Scripting Interpreter: Unix Shell",
        "execution",
        "high",
        # run a file from the current directory, pipe into a shell, or hand
        # a shell a script or -c string
        r"(?<![\w.])\./[\w.-]"
        + r"|\|\s*(?:sh|bash|ash)"
        + _END
        + r"|"
        + _START
        + r"(?:sh|bash|ash|dash|zsh)\s+(?:-c\b|[^\s;|&-])",
    ),
    _rule(
        "T1059.006",
        "Command and Scripting Interpreter: Python",
        "execution",
        "high",
        _START + r"python[23]?(?:\.\d+)?\s+-c\b",
    ),
    # --- Persistence -------------------------------------------------------
    _rule(
        "T1098.004",
        "Account Manipulation: SSH Authorized Keys",
        "persistence",
        "high",
        r"authorized_keys2?\b",
    ),
    _rule(
        "T1053.003",
        "Scheduled Task/Job: Cron",
        "persistence",
        "high",
        _START + r"crontab" + _END + r"|/etc/cron|/var/spool/cron",
    ),
    _rule(
        "T1543.002",
        "Create or Modify System Process: Systemd Service",
        "persistence",
        "high",
        r"/etc/systemd/system/|" + _START + r"systemctl\s+enable\b",
    ),
    _rule(
        "T1136.001",
        "Create Account: Local Account",
        "persistence",
        "high",
        _START + r"(?:useradd|adduser)" + _END,
    ),
    # Not after "/": /etc/passwd is a file, not the passwd command.
    _rule(
        "T1098",
        "Account Manipulation",
        "persistence",
        "high",
        r"(?<![\w./-])(?:chpasswd|passwd|usermod)" + _END,
    ),
    # --- Defense evasion ---------------------------------------------------
    _rule(
        "T1140",
        "Deobfuscate/Decode Files or Information",
        "defense-evasion",
        "medium",
        _START
        + r"base64\s+(?:-d|--decode)\b|"
        + _START
        + r"xxd\s+-r\b|"
        + _START
        + r"openssl\s+enc\b",
    ),
    _rule(
        "T1070.003",
        "Indicator Removal: Clear Command History",
        "defense-evasion",
        "medium",
        r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null|\bHISTSIZE=0\b"
        # Bounded repeats only: with * here, search() restarting at every
        # ">" made this quadratic (review of #27).
        + r"|(?:\brm|>)\s{0,16}(?:-\w{1,16}\s{1,16})?[^\s;|&>]{0,256}\.bash_history\b",
    ),
    _rule(
        "T1222.002",
        "File and Directory Permissions Modification: Linux and Mac",
        "defense-evasion",
        "medium",
        _START + r"(?:chmod|chattr|chown)" + _END,
    ),
    _rule(
        "T1562.001",
        "Impair Defenses: Disable or Modify Tools",
        "defense-evasion",
        "medium",
        _START
        + r"setenforce\s+0\b"
        + r"|"
        + _START
        + r"ufw\s+disable\b"
        + r"|"
        + _START
        + r"iptables\s+-F\b"
        + r"|"
        + _START
        + r"systemctl\s+(?:stop|disable)\s+(?:firewalld|apparmor|ufw|auditd)\b"
        + r"|"
        + _START
        + r"service\s+(?:iptables|firewalld|apparmor|auditd)\s+stop\b",
    ),
    _rule(
        "T1070.004",
        "Indicator Removal: File Deletion",
        "defense-evasion",
        "low",
        _START + r"(?:rm|shred|unlink)" + _END,
    ),
    # --- Impact ------------------------------------------------------------
    _rule(
        "T1496",
        "Resource Hijacking",
        "impact",
        "high",
        r"xmrig|minerd|cpuminer|stratum\+(?:tcp|ssl)|cryptonight|--donate-level|nicehash|c3pool|supportxmr|nanopool|moneroocean",
        re.IGNORECASE,
    ),
)

# Techniques found from events rather than commands.
BRUTE_FORCE = (
    "T1110.001",
    "Brute Force: Password Guessing",
    "credential-access",
    "low",
)
VALID_ACCOUNTS = ("T1078", "Valid Accounts", "initial-access", "low")
INGRESS_TRANSFER = ("T1105", "Ingress Tool Transfer", "command-and-control", "high")

_SEVERITY = {rule.id: rule.severity for rule in COMMAND_RULES} | {
    BRUTE_FORCE[0]: BRUTE_FORCE[3],
    VALID_ACCOUNTS[0]: VALID_ACCOUNTS[3],
}

COMMAND_EVENTS = ("cowrie.command.input", "cowrie.command.failed")


def clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit]


def match_command(command: str) -> list[Rule]:
    """The rules that match one command (only its first MAX_INPUT bytes)."""
    text = _cap(command)
    return [rule for rule in COMMAND_RULES if rule.pattern.search(text)]


def analyse(events: list[dict]) -> dict:
    """Tag one session.

    `events` are hp-events items (or anything with `eventid` and `data`).
    Returns the techniques in the data contract's shape, plus the counts the
    unmatched-commands table and the scorer need.
    """
    found: dict[str, dict] = {}
    commands: list[str] = []
    unmatched: list[str] = []
    failed_logins = 0

    def add(technique_id: str, name: str, tactic: str, evidence: str) -> None:
        if technique_id not in found:
            found[technique_id] = {
                "id": technique_id,
                "name": name,
                "tactic": tactic,
                "evidence": clip(evidence, MAX_EVIDENCE),
            }

    for event in sorted(
        events, key=lambda e: str(e.get("ts") or e.get("event_key") or "")
    ):
        eventid = event.get("eventid")
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
        if eventid in COMMAND_EVENTS:
            command = data.get("input")
            if not isinstance(command, str) or not command.strip():
                continue
            commands.append(command)
            rules = match_command(command)
            if not rules:
                unmatched.append(command)
            for rule in rules:
                add(rule.id, rule.name, rule.tactic, command)
        elif eventid == "cowrie.login.failed":
            failed_logins += 1
        elif eventid == "cowrie.login.success":
            add(*VALID_ACCOUNTS[:3], "login succeeded")
        elif eventid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            source = data.get("url") or data.get("filename") or "file transfer"
            add(
                *INGRESS_TRANSFER[:3],
                f"{eventid.rsplit('.', 1)[-1]}: {source}"
                if isinstance(source, str)
                else eventid,
            )

    if failed_logins >= BRUTE_FORCE_MIN_FAILURES:
        add(*BRUTE_FORCE[:3], f"{failed_logins} failed logins")

    techniques = sorted(
        found.values(), key=lambda t: (-SEVERITY_POINTS[severity(t["id"])], t["id"])
    )
    return {
        "techniques": techniques,
        "technique_points": technique_points(techniques),
        "commands_total": len(commands),
        "commands_matched": len(commands) - len(unmatched),
        "unmatched": unmatched,
    }


def severity(technique_id: str) -> str:
    return _SEVERITY.get(technique_id, "low")


def technique_points(techniques: list[dict]) -> int:
    """The session score's techniques part: severity points, capped at 25.

    Techniques in UNSCORED are tagged but add no points.
    """
    return min(
        TECHNIQUES_CAP,
        sum(
            SEVERITY_POINTS[severity(t["id"])]
            for t in techniques
            if t["id"] not in UNSCORED
        ),
    )


# --- Unmatched-command normalization (data contract section 5) ------------
# The parts that change on every attack become placeholders, so 500 variants
# of one script count as one pattern. Order matters: URLs before paths, IPs
# before numbers.
_URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>|;&`]+", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")
# {0,4} so compressed forms (2001:db8::1) match too; all repeats are bounded.
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_HEX = re.compile(r"(?<![\w])[0-9A-Fa-f]{16,}(?![\w])")
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_PATH = re.compile(r"(?:~|\.{1,2})?/[^\s'\";|&`<>()]*")
_FILE = re.compile(r"(?<![\w/.<-])[\w-]+\.[A-Za-z0-9]{1,5}(?![\w.])")
_NUM = re.compile(r"(?<![\w])\d{4,}(?![\w])")
_SPACE = re.compile(r"\s+")


def _blob(match: re.Match[str]) -> str:
    text = match.group(0)
    # Only text that looks encoded: digits plus mixed case, or base64 symbols.
    has_digit = any(c.isdigit() for c in text)
    mixed = any(c.islower() for c in text) and any(c.isupper() for c in text)
    symbols = any(c in "+=" for c in text)
    return "<BLOB>" if (has_digit and mixed) or symbols else text


def normalize(command: str) -> str:
    text = _cap(command)
    text = _URL.sub("<URL>", text)
    text = _IPV4.sub("<IP>", text)
    text = _IPV6.sub("<IP>", text)
    text = _HEX.sub("<BLOB>", text)
    text = _B64.sub(_blob, text)
    text = _PATH.sub("<PATH>", text)
    text = _FILE.sub("<PATH>", text)
    text = _NUM.sub("<NUM>", text)
    return clip(_SPACE.sub(" ", text).strip(), MAX_PATTERN)


def pattern_hash(pattern: str) -> str:
    """hp-unmatched's key: the first 16 hex characters of SHA-256."""
    return hashlib.sha256(pattern.encode("utf-8", "replace")).hexdigest()[:16]


def _cap(command: str) -> str:
    """The first MAX_INPUT bytes of a command, as text."""
    raw = command.encode("utf-8", "replace")[:MAX_INPUT]
    return raw.decode("utf-8", "ignore")
