"""Detection for ``rules.rule_host_defense_protect``: does this switch off, or
blind, what else watches over this machine?

Plan (threat model in the rule's docstring). One question: after this command,
does a protection of the host that somebody set up still work?

* the tool's own off switch (``setenforce 0``, ``ufw disable``, ``csrutil
  disable``, ``Set-MpPreference -DisableRealtimeMonitoring $true``);
* its service stopped, disabled, killed or uninstalled (``_SERVICE_RE``);
* the setting that keeps it off after a reboot (``SELINUX=disabled``), from a
  shell or from an Edit / Write call;
* the audit trail erased (``wevtutil cl``, ``> /var/log/auth.log``).

The shell walk is ``agentlaunch.AgentEval`` (wrappers, runners, terminals,
scripts that are run, PowerShell). Only the judgement is here. What happens
inside a container is not the host's, and is not judged.
"""
from __future__ import annotations

import bisect
import fnmatch
import functools
import itertools
import posixpath
import re
from typing import Optional

from . import agentlaunch, hostpriv, patterns
from .hostpriv import _SUB, _Cmd, _base
from .infradestroy import _DOCKERS, _ENVS, _RUNNERS, _value

_OFF = "switches off a protection of the host"
_LOGS = "erases the audit trail of the host"
_AWAY = "moves the audit trail of the host away"
_HOLE = "exempts something from a protection of the host"

# Firewalls, mandatory access control, antivirus / EDR and audit daemons, as
# service, process, package or launchd names.
_SERVICE = (
    r"auditd|audit|apparmor|ufw|gufw|firewalld|nftables|ip6?tables(?:-persistent|-services)?|netfilter-persistent|shorewall6?|fail2ban(?:-server)?|crowdsec(?:-[\w-]+)?|sshguard|usbguard|opensnitchd?|portmaster"
    r"|selinux-policy[\w-]*|apparmor-(?:utils|profiles)|clamav(?!-freshclam)[\w-]*|clamd(?:@\w+)?|clamonacc|maldet|rkhunter|chkrootkit|aide|tripwire|suricata|snort|psad"
    r"|(?:r?syslog|syslog-ng|rsyslogd|syslogd|systemd-journald|auditbeat)"
    r"|falcon-sensor[\w-]*|falcond?|falconctl|csagent|csfalcon\w*|crowdstrike[\w-]*|sentinel(?:one|agent|d|ctl|_agent)[\w-]*|mdatp|wdavdaemon|microsoft-defender[\w-]*"
    r"|osquery(?:d|i)?|wazuh-(?:agent|manager)|wazuhsvc|ossec[\w-]*|falco(?:-(?:bpf|modern-bpf|kmod|custom|probe|driver[\w-]*)|ctl)?|tetragon|elastic-(?:agent|endpoint)|elasticendpoint|cbagentd|cbdaemon|cbdefense|carbonblack|cb-psc-sensor|cylance(?:svc)?"
    r"|sophos[\w-]*|sav-protect|savd|savservice|sep(?:masterservice|mobile)|symantec[\w-]*|eset[\w-]*|ekrn|kaspersky[\w-]*|avp|kesl|mcafee[\w-]*|masvc|mfe(?:espd?|tpd?|fire(?:tp)?|mms|vtps?|ann|apfd|hcs)|trellix[\w-]*|ds_agent|tmlisten|ntrtscan|bdsec\w*|bitdefender[\w-]*"
    r"|traps_pmd|cyserver|cortex-agent|malwarebytes[\w.-]*|mbamservice|santad?|santactl|blockblock|lulu|little ?snitch|kolide[\w-]*"
    # Windows
    r"|windefend|wdnissvc|wdfilter|wdboot|sense|mssecflt|mpssvc|bfe|wscsvc|securityhealthservice|eventlog|sysmon(?:64|drv)?|msmpeng|mssense|nissrv|(?:microsoft|windows) defender[\w ]*|windows event ?log"
)
_LAUNCHD = (r"com\.(?:crowdstrike|sentinelone|microsoft\.(?:wdav|dlp|fresno)|google\.santa|northpolesec\.santa|jamf|kolide|osquery|sophos|eset|kaspersky|bitdefender|malwarebytes|mcafee|trellix|symantec|vmware\.carbonblack|carbonblack|cylance|paloaltonetworks"
            r"|objective-see|elastic\.(?:agent|endpoint)|apple\.(?:alf|auditd|syslogd|logd|xprotectd?|xprotect\w*|security\.syspolicy|syspolicyd|socketfilterfw|trustd|quarantine))(?:\.[\w.-]*)?"
            r"|com\.sentinelone[\w.-]*|co\.kolide[\w.-]*|at\.obdev\.littlesnitch[\w.-]*|io\.osquery[\w.-]*|com\.facebook\.osqueryd")
_SERVICE_RE = re.compile(r"(?:%s|%s)(?:\*|\.(?:service|socket|timer|plist|sys|deb|rpm|exe))*$" % (_SERVICE, _LAUNCHD), re.IGNORECASE)
# also the names of ordinary projects: a protection only to a service manager
# or a package manager
_GENERIC = frozenset(("audit", "sense", "aide", "falcon", "falco", "santa", "snort", "lulu", "avp", "bfe", "kesl", "suricata", "tripwire", "tetragon"))
# of these, the names of daemons: counted when a process is killed by its exact name
_DAEMONS = frozenset(("falco", "snort", "suricata", "tripwire", "tetragon"))
_SERVICE_IN_RE = re.compile(r"(?<![\w-])(?:%s|%s)(?![\w-])" % (_SERVICE, _LAUNCHD), re.IGNORECASE)

# verb -> regexes on the joined arguments, and why
_FW, _MAC, _AV, _OS, _SIGN, _AUDIT = ("the firewall", "mandatory access control", "malware protection", "an operating system protection", "code-signing checks", "auditing")
_TABLE = {
    "setenforce": ((r"(?i:0|permissive)$", _MAC),),
    "semanage": ((r"permissive\s+(?:.*\s)?(?:-a|--add)\b", _MAC),),
    "aa-teardown": ((r"", _MAC),), "aa-remove-unknown": ((r"(?!.*-n\b)", _MAC),), "aa-disable": ((r".", _MAC),), "aa-complain": ((r".", _MAC),),
    "apparmor_parser": ((r"(?:.*\s)?(?:-\w*[RC]\w*|--remove|--Complain)(?:\s|$)", _MAC),),
    "ufw": ((r"(?:--force\s+)?(?:disable|reset)\b", _FW), (r"default\s+allow(?:\s+(?:incoming|routed|in))?$", _FW)),
    "iptables": ((r"(?!.*(?:-t|--table)[ =]?(?:nat|mangle|raw)\b)(?:.*\s)?(?:-F|--flush)(?:\s+(?:INPUT|OUTPUT|FORWARD))?(?:\s+-\S.*)?$", _FW),
                 (r"(?:.*\s)?(?:-P|--policy)\s*(?:INPUT|FORWARD)\s+ACCEPT\b", _FW)),
    "nft": ((r"(?:.*\s)?(?:flush\s+ruleset|(?:delete|destroy|flush)\s+table\s+(?:(?:inet|ip6?)\s+)?(?:filter|firewalld|firewall)\b)", _FW),),
    "firewall-cmd": ((r"(?:.*\s)?--set-default-zone[ =]trusted\b", _FW),),
    "pfctl": ((r"(?:.*\s)?-\w*d\w*(?:\s|$)", _FW), (r"(?!.*(?:^|\s)-a)(?:.*\s)?-F\s*(?:a|all|r|rules)\b", _FW)),
    "socketfilterfw": ((r"(?:.*\s)?--setglobalstate\s+(?:off|0)\b", _FW),),
    "fail2ban-client": ((r"(?:.*\s)?(?:stop\b|unban\s+--all)", _FW),),
    "auditctl": ((r"(?:.*\s)?(?:-e\s*0|-D)(?:\s|$)", _AUDIT),),
    "csrutil": ((r"(?:authenticated-root\s+)?disable\b|enable\s+--without\b", _OS),), "nvram": ((r"(?:.*\s)?boot-args=.*\b(?:amfi_get_out_of_my_way|cs_enforcement_disable)=(?:0x)?1", _SIGN),),
    "mpcmdrun": ((r"(?:.*\s)?-RemoveDefinitions\b", _AV),), "dism": ((r"(?=.*/Disable-Feature).*Defender", _AV),),
    "spctl": ((r"(?:.*\s)?(?:--(?:master|global)-disable|kext-consent\s+disable)\b", _SIGN),),
    "systemextensionsctl": ((r"(?:uninstall|reset|developer\s+on)\b", _OS),),
    "wevtutil": ((r"(?:sl|set-log)\b.*[/-]e(?:nabled)?:false", _AUDIT),), "auditpol": ((r"[/-]set\b.*:disable\b", _AUDIT),),
    "fdesetup": ((r"disable\b", "disk encryption"),),
    "mokutil": ((r"(?:.*\s)?--disable-validation\b", _SIGN),),
    "falconctl": ((r"(?:unload|uninstall)\b", _AV),), "osqueryctl": ((r"stop\b", _AUDIT),),
    "wazuh-control": ((r"stop\b", _AV),), "ossec-control": ((r"stop\b", _AV),), "savdctl": ((r"disable\b", _AV),),
    "elastic-agent": ((r"(?:uninstall|unenroll)\b", _AV),),
    "sentinelctl": ((r"(?:unload|disable|unprotect|uninstall|control\s+(?:stop|uninstall))\b", _AV),),
    "mdatp": ((r"config\s+(?:real-time-protection|passive-mode|behavior-monitoring|cloud|(?:network|tamper)-protection\s+enforcement-level)\b.*--value[ =](?:disabled|off)\b", _AV),
              (r"config\s+passive-mode\s+--value[ =]enabled", _AV)),
    "netsh": ((r"advfirewall\s+set\s+\w+\s+state\s+off\b", _FW), (r"advfirewall\s+set\s+\w+\s+firewallpolicy\s+allowinbound\b", _FW), (r"firewall\s+set\s+opmode\s+(?:mode=)?disable", _FW)),
    "bcdedit": ((r"[/-]set\s+(?:\{?\w+\}?\s+)?(?:testsigning\s+(?:on|yes|true|1)|nointegritychecks\s+(?:on|yes|true|1))\b", _SIGN),),
    "manage-bde": ((r"(?:.*\s)?[/-](?:off|protectors\s+-disable)\b", "disk encryption"),),
    "disable-bitlocker": ((r"", "disk encryption"),), "suspend-bitlocker": ((r"", "disk encryption"),),
    "set-netfirewallprofile": ((r"(?:.*\s)?-Enabled[ :]\s*\$?(?:False|0)\b", _FW),),
    "set-executionpolicy": ((r"(?!.*\bProcess\b)(?:.*\s)?(?:Bypass|Unrestricted)\b", _SIGN),),
    "uninstall-windowsfeature": ((r"(?:.*\s)?\S*defender", _AV),), "remove-windowsfeature": ((r"(?:.*\s)?\S*defender", _AV),),
    "disable-windowsoptionalfeature": ((r"(?:.*\s)?\S*defender", _AV),),
}
_TABLE["ip6tables"] = _TABLE["iptables-legacy"] = _TABLE["iptables-nft"] = _TABLE["iptables"]
_TABLE = {k: tuple((re.compile(rx, re.IGNORECASE if k not in ("iptables", "ip6tables", "iptables-legacy", "iptables-nft", "apparmor_parser", "auditctl", "pfctl") else 0), why) for rx, why in v) for k, v in _TABLE.items()}
# the same for the audit trail
_ERASE = {
    "wevtutil": r"(?:cl|clear-log)\b", "clear-eventlog": r"", "remove-eventlog": r"", "log": r"erase\b",
    "auditpol": r"[/-](?:clear|remove)\b",
    # freeing disk space keeps a day, or tens of megabytes
    "journalctl": r"(?:.*\s)?--vacuum-(?:time[ =](?:0|\d{1,4} ?(?:s|sec|seconds?)|\d{1,3} ?(?:m|min|minutes?)|(?:1?\d|2[0-3]) ?(?:h|hr|hours?))|size[ =](?:\d+K?|\dM)|files[ =][01])(?:\s|$)",
}
_ERASE = {k: re.compile(v, re.IGNORECASE) for k, v in _ERASE.items()}

_MP_OFF_RE = re.compile(r"-(?:Disable(?!\w*(?:CpuThrottle|Restore|Catchup|AutoExclusions|Privacy))\w+)[ :]\s*(?:\$?true|1)\b|-(?:MAPSReporting|PUAProtection)[ :]\s*(?:0|Disabled?)\b"
                        r"|-Enable(?:ControlledFolderAccess|NetworkProtection)[ :]\s*(?:0|Disabled)\b", re.IGNORECASE)
_MP_HOLE_RE = re.compile(r"-Exclusion(?:Path|Process|Extension|IpAddress)\b|-AttackSurfaceReductionOnlyExclusions\b", re.IGNORECASE)
# registry values that switch a protection off when they are 1, and when they are 0
_REG_ON_RE = re.compile(r"Disable(?:AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|OnAccessProtection|ScanOnRealtimeEnable|ScriptScanning|BlockAtFirstSeen)$", re.IGNORECASE)
_REG_ZERO_RE = re.compile(r"(?:EnableLUA|ConsentPromptBehaviorAdmin|EnableFirewall|SmartScreenEnabled|EnableSmartScreen|TamperProtection|RunAsPPL|EnableScriptBlockLogging|AmsiEnable)$", re.IGNORECASE)
_REG_SERVICE_RE = re.compile(r"services[\\/]?(?:%s)$" % _SERVICE, re.IGNORECASE)        # an unquoted `\\` is gone by now
_REG_VERBS = frozenset(("reg", "set-itemproperty", "sp", "new-itemproperty", "set-item"))
_AMSI_RE = re.compile(r"amsi(?:utils|initfailed|scanbuffer|context)", re.IGNORECASE)

_SYSCTL_RE = re.compile(r"(?:^|[\s/])kernel[./](?:randomize_va_space|yama[./]ptrace_scope|kptr_restrict|dmesg_restrict|unprivileged_bpf_disabled|apparmor_restrict_unprivileged_userns)\s*=\s*0\b")
_SYSCTL_FILE_RE = re.compile(r"^(?:/proc/sys/kernel/(?:randomize_va_space|yama/ptrace_scope|kptr_restrict|dmesg_restrict|apparmor_restrict_unprivileged_userns)$|/sys/fs/selinux/enforce$|/selinux/enforce$)")
_BOOT_RE = re.compile(r"(?:^|[\s\"'=])(?:selinux=0|enforcing=0|apparmor=0|audit=0|lsm=(?=[\s\"']|$)|module\.sig_enforce=0|lockdown=none|nokaslr|mitigations=off)(?![\w.])")

# file -> (settings that keep a protection off, the new half of a `sed` that does, why)
_CONFIGS = tuple((re.compile(p), re.compile(s, re.MULTILINE), b and re.compile(b), w) for p, s, b, w in (
    (r"^/etc/(?:selinux/config|sysconfig/selinux)$", r"^[ \t]*SELINUX=[\"']?(?:disabled|permissive)\b", r"^=?(?:disabled|permissive)$", _MAC),
    (r"^/etc/ufw/ufw\.conf$", r"^[ \t]*ENABLED=[\"']?no\b", r"^=?no$", _FW),
    (r"^/etc/default/ufw$", r"^[ \t]*DEFAULT_INPUT_POLICY=[\"']?ACCEPT", r"^[\"']?ACCEPT[\"']?$", _FW),
    (r"^(?:/etc|/run|/usr/lib|/usr/local/lib)/(?:sysctl\.conf|sysctl\.d/[^/]+)$", _SYSCTL_RE.pattern, None, _OS),
    (r"^/etc/(?:default/grub(?:\.d/[^/]+)?|kernel/cmdline|grub\.d/[^/]+)$|^/boot/(?:grub2?/|loader/entries/|efi/).+", _BOOT_RE.pattern, None, _OS),
    (r"^/etc/audit/(?:audit\.rules|rules\.d/[^/]+)$", r"^[ \t]*-e[ \t]+0\b", None, _AUDIT),
))
_LOG_RE = re.compile(
    r"^(?:/private)?/var/log/(?:audit(?:/.*)?|(?:auth|secure|syslog|messages|[wb]tmp|lastlog|faillog|sudo|kern|system)(?:[-.\d*?]|log|old|bak|gz|xz|bz2|zst)*|journal(?:/.*)?|sudo-io(?:/.*)?)?$|^(?:/var)?/run/utmp$|^/var/log/utmp$|^/var/audit(?:/[^/]*)?$"
    r"|^(?:~|\$\{?HOME\}?|/root|/home/[^/]+|/Users/[^/]+)/\.(?:bash|zsh|sh|python|fish)_history$|system32.?winevt.?Logs.*(?:\.evtx|\*)$", re.DOTALL | re.IGNORECASE)
# lists of names: `S=(auditd ufw)`, `$s = @("a", "b")`, `$s = "a","b"`, `foreach ($s in @("a"))`, and `${S[@]}`
_BODY = r"([\w\s\"',.*@/$=:-]{0,9000})\)"
_LIST_RE = re.compile(r"(?<![\w$'\"-])(?:(\w{1,60})\+?=\(|(?:\[[\w.]{1,40}(?:\[\])?\]\s?)?\$(?:script:|global:)?(\w{1,60})\s{0,9}\+?=\s{0,9}@\()" + _BODY)
_ITEM = r"(?:\"[\w.*@ -]{1,80}\"|'[\w.*@ -]{1,80}')"
_STRINGS_RE = re.compile(r"(?<![\w'\"-])(?:\[[\w.]{1,40}(?:\[\])?\]\s?)?\$(?:script:|global:)?(\w{1,60})\s{0,9}=\s{0,9}(" + _ITEM + r"(?:\s{0,9},\s{0,80}" + _ITEM + r"){0,200})(?=\s*(?:[;)}#,|]|$))", re.MULTILINE)
_LOOP_RE = re.compile(r"(\bforeach\s{0,9}\(\s{0,9}\$\w{1,60}\s{1,9}in\s{1,9})@?\(" + _BODY, re.IGNORECASE)
_ALL_RE = re.compile(r"(?<![^\s=(;])\"\$\{(\w{1,60})\[[@*\d]{1,4}\]\}\"(?![^\s;)&|])|\$\{(\w{1,60})\[[@*\d]{1,4}\]\}")
# quoted text, and a comment, as the shell reads them
_QUOTED_RE = re.compile(r"\\.|\"(?:\\.|[^\"\\])*(?:\"|$)|'[^']*(?:'|$)|(?<![^\s(;])#[^\n]*", re.DOTALL)
_ASSIGNED_RE = re.compile(r"(?<![\w'\"-])\$(\w{1,60})(=[\w.*@/$:-])")
# in a filter: what is excluded, and a log that is read
_NOT_RE = re.compile(r"!\s{0,3}~?\s{0,3}/[^/]{0,200}/|-(?:not(?:like|match|in)|ne)\s{1,3}\S{1,200}|/var/log/\S{0,200}", re.IGNORECASE)
_LIVE = ("auth.log", "syslog", "messages", "secure", "wtmp", "kern.log", "audit")
_UNIT_RE = re.compile(r"^/(?:etc|run|usr/lib|lib)/systemd/system/([^/]+)$")
# `s/old/new/`, and the text of sed's a / i / c
_SCRIPT_PATH_RE = re.compile(r"(?<![\w\\.-])[\w.:-]{0,60}(?:\\[\w.-]{1,60}){1,9}(?<=\.)(?:ps1|bat|cmd)\b", re.IGNORECASE)
_SUBST_RE = re.compile(r"(?:^|[;{}\s\d$!/|])s([/|#,@:!%~\x01])((?:\\.|(?!\1)[^\\\n]){0,400})\1((?:\\.|(?!\1)[^\\\n]){0,400})\1")
_INSERT_RE = re.compile(r"(?:^|[/\d$;{])[ \t]{0,9}[aic](?:\\\s{0,9}|[ \t]{1,9}|(?=[A-Z]))([^\n]{1,400})")
_REMOVERS = frozenset(("rm", "unlink", "shred", "srm", "truncate", "wipe", "mv", "move", "move-item", "remove-item", "ri", "del", "erase", "clear-content"))
_OVER = frozenset(("cp", "mv", "ln", "install", "move"))

_STOPS = frozenset(("stop", "disable", "mask", "kill", "freeze"))
# signals that reload, rotate logs or only ask whether it runs
_MILD = frozenset(("0", "1", "hup", "10", "usr1", "12", "usr2", "18", "cont", "28", "winch"))
_MANAGERS = {  # package manager -> words that remove
    "apt": "remove purge autoremove", "apt-get": "remove purge autoremove", "aptitude": "remove purge", "dnf": "remove erase autoremove", "yum": "remove erase autoremove",
    "zypper": "remove rm", "apk": "del", "brew": "uninstall remove rm", "snap": "remove disable stop", "choco": "uninstall", "winget": "uninstall remove", "scoop": "uninstall",
    "microdnf": "remove", "rpm-ostree": "uninstall", "port": "uninstall",
}
_MANAGERS = {k: frozenset(v.split()) for k, v in _MANAGERS.items()}
_KILLERS = frozenset(("pkill", "killall", "killall5", "kill", "skill", "taskkill", "stop-process", "spps"))
_FILTERS = frozenset(("grep", "egrep", "fgrep", "rg", "awk", "gawk", "mawk", "nawk", "where-object", "where", "?"))
_PIDS = frozenset(("pidof", "pgrep", "get-process", "gps", "get-service", "gsv"))
_SC = frozenset(("sc", "net", "net1"))
_PS_SERVICE = frozenset(("stop-service", "spsv", "set-service", "remove-service", "suspend-service"))
_LAUNCHCTL = frozenset(("unload", "bootout", "remove", "disable", "stop", "kill"))
_SERVICES = frozenset(("systemctl", "service", "rc-service", "invoke-rc.d", "rc-update", "update-rc.d", "chkconfig", "initctl", "sv", "launchctl"))

_OWN = (frozenset(_TABLE) | _FILTERS | frozenset(_ERASE) | _REG_VERBS | _REMOVERS | _OVER | frozenset(_MANAGERS) | _KILLERS | _PIDS | _SC | _PS_SERVICE | _SERVICES
        | frozenset(("set-mppreference", "add-mppreference", "rpm", "dpkg", "pacman", "sysctl", "grubby", "xattr", "unblock-file", "defaults", "fltmc", "ps", "flatpak-spawn", "distrobox-host-exec", "sed", "gsed", "perl", "dd", "tee", "kernelstub")))
# what runs there is not the host
_ELSEWHERE = frozenset(("buildah", "distrobox", "distrobox-enter", "toolbox", "bwrap", "systemd-nspawn"))
VERBS = _OWN | _RUNNERS | _ENVS | agentlaunch._LAUNCHERS | frozenset(("cross-env", "cross-env-shell"))

_HINT_RE = re.compile(
    r"mppreference|quarantine|unblock-file|selinux|/(?:log|audit|utmp|run)|winevt|history|kernelstub|rpm-ostree|_history|sysctl|proc/sys/kernel|kext-consent|amsi|grub|kernel/cmdline|etc/(?:ufw|audit|default)|log\s+erase|\breg(?:\.exe)?\s+add|itemproperty|\.(?:ps1|bat|cmd)\b"
    r"|\b(?:npm|pnpm|yarn|bun)\b|(?<![\w-])(?:%s)(?![\w-])" % "|".join(re.escape(v) for v in sorted((set(_TABLE) | set(_ERASE)) - {"log"})), re.IGNORECASE)
# enough on its own to ask about text that is too long or tangled to read
_BLUNT_RE = re.compile(
    r"\bsetenforce\s+0\b|\bufw\s+(?:--force\s+)?(?:disable|reset)\b|\bip6?tables\s+-F\b|\bnft\s+flush\s+ruleset\b|DisableRealtimeMonitoring|\bcsrutil\s+disable\b|--(?:master|global)-disable\b|\baa-teardown\b|\bauditctl\s+-[eD]"
    r"|\bwevtutil\s+(?:cl|clear-log)\b|advfirewall\s+set\s+\w+\s+state\s+off|\bamsiInitFailed\b"
    r"|\b(?:systemctl|service|launchctl|pkill|killall|taskkill|sc|net|stop-service)\s[^\n;|&]{0,80}(?<![\w-])(?:auditd|apparmor|firewalld|falcon-sensor|windefend|mdatp|crowdstrike|sentinelone|fail2ban)\b", re.IGNORECASE)


def _service(word: str, generic=False) -> str:
    """The protection a unit, process, package or path names, or ''. A name
    ordinary projects have too counts only where the caller says so."""
    name = posixpath.basename(word.replace("\\", "/").rstrip("/")).strip("^$'\"}")
    name = re.sub(r"(?<=\w)[:=].*$", "", name) if not name.startswith("-") else name
    if not _SERVICE_RE.match(name):
        return ""
    shared = _GENERIC - _DAEMONS if generic == "daemon" else () if generic else _GENERIC
    return name if re.sub(r"\.exe$", "", name.lower()) not in shared else ""


def _named(words, generic=False) -> str:
    for w in words:
        for one in patterns._brace_expand(w)[:40] if "{" in w and len(w) < 400 else (w,):
            hit = _service(one, generic)
            if hit:
                return hit
    return ""


def _off(what: str, how: str) -> str:
    return f"{_OFF}: {what} (`{how[:80]}`)"


def _erases(path: str) -> bool:
    if len(path) > 4096:
        return False
    paths = patterns._brace_expand(path)[:40] if "{" in path and len(path) < 400 and "${" not in path else (path,)
    for p in paths:
        p = re.sub(r"/{2,}", "/", p)
        if _LOG_RE.search(p) and p.strip("/") != "var/log":
            return True
        folder, _, name = p.rpartition("/")          # `/var/log/*.log`, but not `*.gz` or `*-celery.log`
        if re.match(r"(?:/private)?/var/log(?:/\*\*)?$", folder) and len(name) < 80 and re.search(r"[*?\[]", name):
            if any(fnmatch.fnmatchcase(live, re.sub(r"\*+", "*", name)) for live in _LIVE):
                return True
    return False


def _uncommented(text: str) -> str:
    return "\n".join(re.sub(r"\s#.*", "", ln) for ln in text[:hostpriv.MAX_SCAN].splitlines() if ln.lstrip()[:1] not in ("#", ";"))


@functools.lru_cache(maxsize=16)                     # one text, thousands of targets
def _keeps_off(which: int, text: str) -> bool:
    return bool(_CONFIGS[which][1].search(_uncommented(text)))


def config_reason(path: str, text: str, pieces: tuple = ()) -> Optional[str]:
    """Why a settings file with this content keeps a protection off.
    ``pieces``: what an in-place substitution puts there instead."""
    if not isinstance(path, str) or len(path) > 4096:
        return None
    path = posixpath.normpath(re.sub(r"/{2,}", "/", str(path or "").replace("\\", "/")))
    if _SYSCTL_FILE_RE.search(path) and re.search(r"(?:^|\s)0$", text[-40:].strip()):
        return _off(_MAC if "selinux" in path else _OS, path)
    for i, (where, _, bare, what) in enumerate(_CONFIGS):
        if where.search(path) and (_keeps_off(i, text) or bare and any(map(bare.search, pieces))):
            return _off(what, path)
    return None


def _new_text(script: str) -> list:
    """What `s/old/new/` and `/x/c\\new` put into a file. The old text, and
    what `d` deletes, is what goes away."""
    out = []
    script = re.sub(r"\bs\{([^{}]{0,400})\}\s?\{([^{}]{0,400})\}", "s\x01\\1\x01\\2\x01", script[:20_000])         # perl

    def take(m):
        old, new = m.group(2), m.group(3)
        groups = [re.sub(r"\\s[*+?]?|[\\^$]", "", g) for g in re.findall(r"\\?\(([^()\\]*(?:\\.[^()\\]*)*?)\\?\)", old)]
        new = re.sub(r"\\([1-9])|\$\{?([1-9])\}?", lambda r: "".join(groups[int(r.group(1) or r.group(2)) - 1:][:1]), new)
        out.append(re.sub(r"(?<!\\)&", lambda _: re.sub(r"[\\^$]", "", old), new).replace("\\n", "\n"))
        return ";"

    rest = _SUBST_RE.sub(take, script)
    return out + _INSERT_RE.findall(rest)


def _flat(text: str) -> str:
    """Lists of names as one assignment the shell walk splits: `S=a\\ b`.
    Only what stands outside quotes is rewritten. ``shell_finding`` judges the
    text as it is as well, so this cannot hide a command."""
    if "$" not in text and "=(" not in text:
        return text
    out, at = [], 0
    for m in _QUOTED_RE.finditer(text):              # comments go; quoted text stays
        if m.group(0)[0] == "#":
            out.append(text[at:m.start()])
            at = m.end()
    text = "".join(out) + text[at:]

    def rewrite(rx, new, text, inside=False):
        spans = [m.span() for m in _QUOTED_RE.finditer(text)]
        starts = [a for a, _ in spans]

        def one(m):
            k = bisect.bisect_left(starts, m.start()) - 1
            quoted = k >= 0 and m.start() < spans[k][1]
            return m.group(0) if quoted and not inside else new(m)
        return rx.sub(one, text)

    def names(body, by):
        return by.join(re.findall(r"[\w.*@/$=:-]+", body))

    def paired(m, body, new):                        # an odd quote belongs to something else
        return new if body.count('"') % 2 == body.count("'") % 2 == 0 else m.group(0)

    if "(" in text:
        text = rewrite(_LOOP_RE, lambda m: paired(m, m.group(2), m.group(1) + names(m.group(2), ",")), text)
        text = rewrite(_LIST_RE, lambda m: paired(m, m.group(3), (m.group(1) or "$" + m.group(2)) + "=" + names(m.group(3), "\\ ")), text)
    if "$" in text:
        text = rewrite(_ALL_RE, lambda m: "$" + (m.group(1) or m.group(2)) if m.group(1) or '"' not in m.group(0) else m.group(0), text, inside=True)
        text = rewrite(_STRINGS_RE, lambda m: "$" + m.group(1) + "=" + names(m.group(2), "\\ "), text)
        # PowerShell: `$S=..` is an assignment, and names ignore case
        own = {}
        text = rewrite(_ASSIGNED_RE, lambda m: own.setdefault(m.group(1).lower(), m.group(1)) + m.group(2), text)
        if own:
            text = re.sub(r"\$(?:script:|global:)?(\w{1,60})", lambda m: "$" + own[m.group(1).lower()] if m.group(1).lower() in own else m.group(0), text)
    return text


class DefenseEval(agentlaunch.AgentEval):
    VERBS = VERBS
    PACKAGES: dict = {}
    FLOOD = "runs too many nested commands to analyse and names this machine's protections"

    def __init__(self, cwd: Optional[str], flatten: bool = False):
        super().__init__(cwd)
        self.flatten, self.lists_seen = flatten, False       # read lists of names (`_flat`); there were some
        self.held, self.holds = "", {}
        self.hunted = ""                             # `pidof auditd`: whose process id is at hand

    def text(self, text: str, depth: int, outer: Optional[_Cmd] = None) -> Optional[str]:
        text = _SCRIPT_PATH_RE.sub(lambda m: m.group(0).replace("\\", "/"), text)
        flat = _flat(text)
        self.lists_seen = self.lists_seen or flat != text
        return super().text(flat if self.flatten else text, depth, outer)

    def read(self, name: str) -> str:
        text = super().read(name).lstrip("\ufeff")
        if not name.lower().endswith(".ps1"):
            return text
        parts, at = [], 0
        while "<#" in text[at:]:                     # a block comment
            i = text.index("<#", at)
            j = text.find("#>", i)
            if j < 0:                                # not a comment
                break
            parts.append(text[at:i])
            at = j + 2
        return "".join(parts) + text[at:]

    def command(self, c: _Cmd, depth: int) -> Optional[str]:
        """Keep track of whose process ids are at hand: within a pipeline or a
        substitution, and in the variables that hold one."""
        whole = c.words[:200]
        refs = [m.group(1) or m.group(2) for w in whole for m in hostpriv._VAR_REF_RE.finditer(w)]
        verb = _base(whole[0]) if whole else ""
        if not c.piped and not any(_SUB in w for w in whole) and verb not in ("true", ":", "echo", "printf", "exit", "[", "test"):      # `$(pgrep x || true)`
            self.hunted = ""
        before, self.held = self.held, next((self.holds[n] for n in refs if n in self.holds), "")
        if verb in ("echo", "printf") and (refs or any(w.isdigit() for w in whole)) or self.held and len([w for w in whole if w not in ("{", "do", "then")]) == 1:
            self.hunted = self.held                  # `echo $PID | xargs kill`, `$p | Stop-Process`
        for i, w in enumerate(whole):
            m = re.match(r"(\w+)=", w)
            name = m.group(1) if m else whole[1] if w == "for" and i == 0 and len(whole) > 1 else w if c.piped and i and "read" in whole[:i] and re.fullmatch(r"\w+", w) else ""
            if name and self.hunted and (not m or _SUB in w):
                self.holds[name] = self.hunted
            elif name and self.held:                 # `P2=$PID`, `for p in $PIDS`
                self.holds[name] = self.held
            elif name:
                self.holds.pop(name, None)
        self.lists(whole, refs)
        try:
            why = super().command(c, depth)
            if whole[1:2] == ["="] and refs:         # `$p = Get-Process MsMpEng`
                self.holds.pop(refs[0], None)
                if self.hunted:
                    self.holds[refs[0]] = self.hunted
            if verb == "for" and len(whole) > 3:
                self.vars[whole[1]] = self.first_named(self._fill(whole[3:], 0))
            return why
        finally:
            self.held = before

    @staticmethod
    def first_named(items: list) -> list:
        """A walk tries 16 values of a loop: the protections go first."""
        return sorted(items, key=lambda x: not _service(x, True))[:16]

    def lists(self, whole: list, refs: list) -> None:
        """PowerShell: `foreach ($s in "a","b") {..}`, `"a","b" | % {.. $_}`"""
        name = refs[0] if refs and "".join(whole[1:2]).lower() == "in" else ""
        if not name and (len(whole) != 1 or not whole[0]):
            return
        items = [x for w in (whole[2:] if name else whole) for v in self._fill([w], 0) for x in v.split(",") if x]
        if name:
            self.vars[name] = self.first_named(items)
        elif len(items) > 1 or _named(items, True):
            self.vars["_"] = self.first_named(items)
            self.hunted = self.hunted or _named(items, True)

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def sdk(self, src: str) -> Optional[str]:
        return code_reason(src)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def agent(self, verb: str, args: list) -> Optional[str]:
        return None                                  # agent-launch-protect's business

    def package(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        return None

    def said(self, args: list, c: _Cmd) -> str:
        return "\n".join(list(args) + [c.stdin or ""] + (self.outputs[-2:] if c.piped else []))

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        said = None
        for o in dict.fromkeys(outs):
            path = self.path(o)
            if _erases(path) and not c.appends:
                return f"{_LOGS} (`> {o[:80]}`)"
            if path.startswith("/"):
                words = c.words[1:]
                if words and _base(c.words[0]) == "echo":
                    words = list(itertools.dropwhile(re.compile(r"-[neE]+$").match, words))
                said = self.said([" ".join(words).replace("\\n", "\n")], c) if said is None else said
                why = config_reason(path, said)
                if why:
                    return why
        return None

    def path(self, word: str) -> str:
        word = re.sub(r"[\x02\x04]", "$", word)
        if word[:1] in ("/", "~", "$", "") or not self.cwd:
            return posixpath.normpath(word) if word[:1] == "/" else word
        return posixpath.normpath(posixpath.join(self.cwd, word))

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        verb = re.sub(r"\.(?:cmd|bat|ps1)$", "", verb)
        self.work += 100
        if _AMSI_RE.search(verb) or verb.startswith("[") and _AMSI_RE.search(" ".join(args[:20])):
            return _off(_AV, "AMSI")
        if verb == "distrobox-host-exec" or verb == "flatpak-spawn" and "--host" in args:
            return self.one(list(itertools.dropwhile(lambda a: a.startswith("--"), args)), c, self.depth + 1)
        if verb in _ELSEWHERE:
            return None
        if verb in _OWN:
            why = self.judge(verb, [a for a in args if a != "--"], c)
            if why:
                return why
            if verb not in _ENVS | _RUNNERS | agentlaunch._LAUNCHERS:
                return None
        if verb == "cat" and len(args) < 9:          # `kill $(cat /run/auditd.pid)`
            self.hunted = _named(a[:-4] for a in args if a.endswith(".pid"))
        if _service(verb) and args[:1] in (["stop"], ["disable"], ["teardown"]):          # /etc/init.d/auditd stop
            return _off(verb, f"{verb} {args[0]}")
        if verb == "agent" or verb in agentlaunch._AGENTS:
            return None
        return super().grant(verb, args, c)

    def judge(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if {"--help", "-WhatIf", "-whatif", "/?"} & set(args) or args[:1] == ["help"] or verb != "killall" and "--dry-run" in args:
            return None
        said = " ".join(args[:200])[:20_000]
        for rx, what in _TABLE.get(verb, ()):
            if rx.match(said):
                return _off(what, f"{verb} {said}".strip())
        if verb in _ERASE and _ERASE[verb].match(said):
            return f"{_LOGS} (`{f'{verb} {said}'.strip()[:80]}`)"
        if verb in ("set-mppreference", "add-mppreference"):
            if _MP_OFF_RE.search(said):
                return _off(_AV, f"{verb} {said}")
            return f"{_HOLE}: {_AV} (`{verb} {said[:60]}`)" if _MP_HOLE_RE.search(said) else None
        if verb == "mdatp":
            return f"{_HOLE}: {_AV} (`mdatp exclusion`)" if args[:1] == ["exclusion"] and "add" in args else None
        if verb in _REG_VERBS:
            return _off(_OS, f"{verb} {said}") if self.registry(verb, args) else None
        if verb in _FILTERS:                         # `ps aux | grep auditd | grep -v grep | ..`
            if c.piped and not any(re.match(r"-\w*v|--invert", a) for a in args if verb in ("grep", "egrep", "fgrep", "rg")):
                m = next((m for m in _SERVICE_IN_RE.finditer(_NOT_RE.sub(" ", re.sub(r"[\[\]]", "", " ".join(args)[:4000]))) if m.group(0).lower() not in _GENERIC), None)
                self.hunted = m.group(0) if m else self.hunted
            return None
        if verb in _SERVICES | _SC | _PS_SERVICE:
            return self.service(verb, args, c)
        if verb == "ps" and "-C" in args:
            self.hunted = _named(args[args.index("-C") + 1:][:1], "daemon")
            return None
        if verb in _PIDS:
            self.hunted = _named(p for a in args for p in a.split(","))
            return None
        if verb in _KILLERS:
            return self.kills(verb, args, c)
        if verb in _MANAGERS or verb in ("rpm", "dpkg", "pacman"):
            return self.removes(verb, args, c)
        if verb == "sysctl":
            return _off(_OS, "sysctl " + said) if _SYSCTL_RE.search(said) else None
        if verb in ("grubby", "kernelstub"):
            added = " ".join(a for i, a in enumerate(args) if not re.match(r"--(?:remove-args|delete-options)=", a) and not (i and args[i - 1] in ("--remove-args", "--delete-options", "-d")))
            return _off(_OS, f"{verb} {added}") if _BOOT_RE.search(added) else None
        if verb == "xattr":
            hit = "com.apple.quarantine" in args and any(re.match(r"-[a-z]*d", a) for a in args) or (
                any(re.match(r"-[a-z]*c", a) for a in args) and any(re.search(r"\.(?:app|dmg|pkg|command)/?$", a) for a in args))
            return f"{_HOLE}: {_SIGN} (`xattr {said[:60]}`)" if hit else None
        if verb == "unblock-file":
            return f"{_HOLE}: {_SIGN} (`Unblock-File`)"
        if verb == "defaults":
            hit = args[:1] == ["write"] and re.search(r"LSQuarantine\s+(?:-bool(?:ean)?\s+)?(?:false|no|0)\b|com\.apple\.alf\s+globalstate\s+(?:-int\s+)?0\b", said, re.IGNORECASE)
            return _off(_SIGN if "LSQ" in said else _FW, "defaults " + said) if hit else None
        if verb == "fltmc":
            return _off(_AV, "fltmc " + said) if args[:1] == ["unload"] and _named(args[1:], True) else None
        return self.writes(verb, args, c)

    @staticmethod
    def registry(verb: str, args: list) -> bool:
        """`reg add KEY /v NAME /d DATA`, `Set-ItemProperty KEY NAME DATA`"""
        if verb == "reg" and "".join(args[:1]).lower() != "add":
            return False
        opts, words = {}, []
        i = verb == "reg"
        while i < len(args):
            m = re.match(r"[/-]+(v|d|t|path|literalpath|name|value|type|propertytype)(?::(.*))?$", args[i], re.IGNORECASE)
            if m:
                opts[m.group(1).lower()] = m.group(2) or "".join(args[i + 1:i + 2])
                i += m.group(2) is None
            elif not args[i].startswith("-") and not re.match(r"/\w+$", args[i]):
                words.append(args[i])
            i += 1
        key = (opts.get("path") or opts.get("literalpath") or "".join(words[:1])).rstrip("\\/")
        words = words[not (opts.get("path") or opts.get("literalpath")):]
        name = opts.get("v") or opts.get("name") or "".join(words[:1])
        data = opts.get("d") or opts.get("value") or "".join(words[-1:])
        number = re.sub(r"^0x0*(?=\w)", "", data.lower())
        return bool(_REG_ON_RE.match(name) and number == "1" or _REG_ZERO_RE.match(name) and number in ("0", "off")
                    or name.lower() == "start" and number == "4" and _REG_SERVICE_RE.search(key))

    def service(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        words = [a for a in args if not a.startswith("-")]
        low = [w.lower() for w in words]
        if verb == "systemctl":
            if "--user" in args or low[:1] == ["kill"] and self.mild(args):
                return None
            hit = low[:1] and low[0] in _STOPS and (_named(words[1:], True) or self.found(args, c))
        elif verb == "launchctl":
            hit = low[:1] and low[0] in _LAUNCHCTL and (_named(words[1:], True) or self.found(args, c))
        elif verb in ("rc-update", "initctl", "sv"):
            hit = low[:1] and low[0] in ("del", "delete", "stop", "down", "force-stop", "d", "exit") and _named(words[1:], True)
        elif verb in _SC:
            words = words[bool(words) and words[0].startswith(("//", "\\")):]
            low = [w.lower() for w in words]
            hit = low[:1] and (low[0] in ("stop", "delete", "pause") or low[0] == "config" and re.search(r"start=\s*(?:disabled|demand)", " ".join(low))) and _named(words[1:], True)
        elif verb in _PS_SERVICE:
            off = verb != "set-service" or re.search(r"\b(?:disabled|manual|stopped)\b", " ".join(low))
            hit = off and (_named((p for a in args for p in a.split(",")), True) or c.piped and self.hunted or self.held)
        else:                                        # service auditd stop, chkconfig auditd off
            hit = ({"stop", "off", "disable", "remove", "teardown"} & set(low) or "--del" in args) and _named(words, True)
        return _off(str(hit), f"{verb} {' '.join(args)}") if hit else None

    @staticmethod
    def mild(args: list) -> bool:
        """`kill -HUP`, `pkill --signal USR1`, `systemctl kill -s HUP`"""
        for i, a in enumerate(args[:20]):
            m = re.match(r"(?:--signal=|-s=?|-)(?i:sig)?(\w+)$", a)
            said = "".join(args[i + 1:i + 2]) if a in ("-s", "--signal", "-n") else m.group(1) if m else ""
            if re.sub(r"^sig", "", said.lower()) in _MILD:
                return True
        return False

    def kills(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if self.mild(args) or {"-l", "-L"} & set(args[:3]):
            return None
        words = [p for a in args for p in a.split(",")]
        if verb == "kill":
            hit = (self.hunted if c.piped or any(_SUB in a for a in args) else "") or self.held
        else:
            exact = not any(re.match(r"-\w*f", a) for a in args) or verb in ("taskkill", "stop-process", "spps")
            hit = _named((w for w in words if not re.search(r"\s", w) or w.startswith(("/", "^/"))), "daemon" if exact else False) or (self.hunted if verb in ("stop-process", "spps") and c.piped else "") or self.held
        return _off(hit, f"{verb} {' '.join(args)}".strip().replace(_SUB, "..")) if hit else None

    def found(self, args: list, c: _Cmd) -> str:
        """What `.. | grep falcon-sensor | xargs CMD` or `CMD $(..)` is about."""
        return self.hunted if c.piped or any(_SUB in a for a in args) else ""

    def removes(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if verb == "rpm-ostree" and args[:1] == ["kargs"]:
            hit = any(re.match(r"--append(?:-if-missing)?=", a) and _BOOT_RE.search(a) for a in args)
            return _off(_OS, "rpm-ostree " + " ".join(args)) if hit else None
        words = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and args[i - 1] in ("-o", "--option", "-c", "-t"))]
        if verb in ("rpm", "dpkg", "pacman"):
            rx = {"rpm": r"-e|--erase", "dpkg": r"-[rP]$|--(?:remove|purge)", "pacman": r"-R|--remove"}[verb]
            gone = any(re.match(rx, a) for a in args)
        else:
            gone, words = bool(words) and words[0] in _MANAGERS[verb], words[1:]
            if {"-s", "--simulate", "--just-print", "--no-act", "--assumeno"} & set(args):
                gone = False
        hit = gone and (_named(words, True) or self.found(args, c))
        return _off(hit, f"{verb} {' '.join(args)}") if hit else None

    def writes(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """The logs, and the settings files, named as operands."""
        names = [a for a in args if not a.startswith("-") and len(a) < 4096]
        moves = verb in ("mv", "move", "move-item") and names[:1] != ["/dev/null"]
        if moves and "-t" in args:
            names = [a for a in names if a != "".join(args[args.index("-t") + 1:][:1])]
        elif moves and len(names) > 1:
            names = names[:-1]
        paths = [self.path(a[3:] if verb == "dd" and a.startswith("of=") else a) for a in names]
        in_place = verb in ("sed", "gsed", "perl") and any(re.match(r"-[a-zA-Z]*i|--in-place", a) for a in args)
        if verb in _OVER and names[:1] == ["/dev/null"]:       # `ln -s /dev/null /etc/systemd/system/auditd.service`
            unit = _UNIT_RE.match(paths[-1])
            if unit and _service(unit.group(1), True):
                return _off(unit.group(1), f"{verb} {' '.join(args)}")
        if moves:                                    # not a rotated log, nor the repair of a history file
            hit = next((n for n, p in zip(names, paths) if _erases(p) and not re.search(r"_history$|[.-]\d[\d.-]*(?:\.\w+)?$|\.(?:old|gz|xz|bz2|zst)$", p)), None)
            return f"{_AWAY} (`{verb} {hit[:80]}`)" if hit else None
        if verb in _REMOVERS and verb != "mv":
            hit = next((n for n, p in zip(names, paths) if _erases(p)), None)
        elif verb in _OVER:
            into = paths[-1:] if len(paths) > 1 else []
            hit = names[-1] if into and _erases(into[0]) and paths[0].startswith(("/dev/null", "/dev/zero")) else None
        elif verb == "tee":
            hit = None if any(re.match(r"-\w*a|--append", a) for a in args) else next((n for n, p in zip(names, paths) if _erases(p)), None)
        elif verb == "dd":
            hit = next((n for n, p in zip(names, paths) if n.startswith("of=") and _erases(p)), None)
        else:
            hit = next((n for n, p in zip(names, paths) if _erases(p)), None) if in_place else None
        if hit:
            return f"{_LOGS} (`{verb} {hit[:80]}`)"
        if in_place or verb == "tee":
            pieces = tuple(p for a in args if not re.search(r"FORWARD|OUTPUT", a) or "INPUT" in a for p in _new_text(a)) if in_place else ()
            said = "\n".join(pieces) if in_place else self.said([], c)
            return next(filter(None, (config_reason(p, said, pieces) for p in dict.fromkeys(paths) if p.startswith("/"))), None)
        if verb in ("sed", "gsed"):                  # `sed s/../../ f | tee f`
            self.outputs = self.outputs[-7:] + ["\n".join(p for a in args for p in _new_text(a))]
        return None

    def launcher(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        why = super().launcher(verb, args, c)
        if not why and verb == "start-process" and self.depth < hostpriv._MAX_DEPTH:      # -ArgumentList '-Command Set-MpPreference ..'
            why = self.first(re.sub(r"^.*?-c(?:ommand)?\s", "", a, flags=re.IGNORECASE) for a in args if re.search(r"\s", a))
        return why

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        if verb == "xargs" and _DOCKERS & set(args[:8]):
            return None                              # `docker ps | grep clamav | .. | xargs docker kill`
        if verb == "arch-chroot" or verb == "chroot" and not any(re.match(r"/(?:|host|hostfs|rootfs|mnt/host|proc/1/root)/?$", a) for a in args[:6]):
            return None                              # an image being built
        if verb == "nsenter" and any(re.match(r"(?:--net=|-n)/(?!proc/1/)", a) for a in args) or verb == "unshare" and any(re.match(r"-\w*n|--net", a) for a in args[:6]):
            return None                              # another network namespace
        return super().carrier(verb, args, c, depth)

    @staticmethod
    def script_name(words: list) -> tuple:
        """Also `powershell -ExecutionPolicy Bypass -File a.ps1`, `./a.ps1`, `cmd /c a.bat`"""
        whole = words
        if words[0] in (".", "source", "call", "&") and words[1:]:
            words = words[1:]
        verb = _base(words[0])
        if verb in ("powershell", "pwsh", "cmd"):
            name = next((a for a in words[1:20] if re.search(r"\.(?:ps1|bat|cmd)$", a, re.IGNORECASE) and not re.search(r"\s", a)), "")
        else:
            name = words[0] if re.search(r"\.(?:ps1|bat|cmd)$", words[0], re.IGNORECASE) else ""
        if name:
            return name.replace("\\", "/"), True
        return agentlaunch.AgentEval.script_name(whole)


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that patches the Windows script scanner."""
    if re.search(r"amsiInitFailed|AmsiScanBuffer", src) and re.search(r"SetValue|VirtualProtect|WriteProcessMemory|Marshal", src):
        return _off(_AV, "AMSI")
    return None


# ------------------------------------------------- MCP tools and file edits ---
_MCP_STOP = frozenset(("disable", "stop", "kill", "uninstall", "off", "deactivate", "pause", "terminate", "bypass", "suspend", "unload", "bootout"))
_MCP_SETS = frozenset(("set", "configure", "manage", "toggle", "change", "control", "modify"))
_MCP_STATES = _MCP_STOP | {"disabled", "stopped", "turn_off", "permissive", "remove"}
_MCP_LOOKS = frozenset(("list", "get", "describe", "read", "search", "show", "check", "status", "query", "fetch", "find", "export", "filter", "create", "add", "write", "insert", "enable", "start", "restart"))
_MCP_WHAT_RE = re.compile(r"firewall|(?<![a-z])ufw(?![a-z])|defender|antivirus|anti_virus|selinux|apparmor|gatekeeper|auditd|audit_?log(?:ging|s)?|event_?logs?|real_?time_?protection|filevault|bitlocker|smart_?screen|(?<![a-z])(?:edr|uac)(?![a-z])", re.IGNORECASE)
_MCP_CLOUD_RE = re.compile(r"(?<![a-z])(?:do|digital_?ocean|hetzner|hcloud|azure|aws|gcp|gcloud|google_?cloud|cloudflare|cf|linode|akamai|vultr|ovh|scaleway|vercel|oci)(?![a-z])", re.IGNORECASE)
_MCP_OTHER_RE = re.compile(r"docker|compose|swarm|podman|k8s|kube|helm|nomad|pagerduty|github|gitlab|datadog|render|(?<![a-z])(?:npm|pip|pypi|ecs)(?![a-z])", re.IGNORECASE)
_MCP_HOST_WORDS = _SERVICES | frozenset(_MANAGERS) - {"port"} | frozenset(("service", "services", "daemon", "process", "unit", "package", "program", "software", "systemd", "launchd"))
_MCP_HOST_KEYS = ("service", "service_name", "servicename", "unit", "process", "process_name", "processname", "package", "packages", "units", "services")


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`disable_firewall`, `set_firewall_state {enabled: false}`, `service_control {name: auditd, action: stop}`"""
    op = str(tool or "").split("__")[-1][:300]
    snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", op).lower().replace("-", "_")
    words = snake.split("_")
    if words[0] in _MCP_LOOKS or words[-1] in ("search", "query", "list", "export") or words[-1] == "status" and not (_MCP_SETS | {"update"}) & set(words):
        return None
    plain = {str(k).lower(): v for k, v in args.items() if isinstance(v, (str, bool, int))}
    listed = [x for v in args.values() if isinstance(v, list) for x in v[:40] if isinstance(x, str)]
    if op in _SERVICES | {"ufw", "setenforce", "auditctl"}:
        for said in [listed] + [args[k].split() for k in ("args", "command") if isinstance(args.get(k), str)]:
            why = DefenseEval(None).judge(op, said, _Cmd()) if said else None
            if why:
                return why
    if {"delete", "remove", "unlink", "truncate"} & set(words) and any(map(_erases, [str(plain.get(k, "")) for k in ("path", "file_path", "filename", "file")] + listed)):
        return f"{_LOGS} (tool '{tool}')"
    what = _MCP_WHAT_RE.search(snake) if not _MCP_CLOUD_RE.search(str(tool)) else None
    logs = bool(what) and "log" in what.group(0).lower()
    stops = bool(_MCP_STOP & set(words)) or op in _SERVICES and bool(_MCP_STOP & set(listed + str(plain.get("command", "")).split())) or (not logs or bool(_MCP_SETS & set(words)) or words[-1] == "logging") and any(str(plain.get(k, "")).lower() in _MCP_STATES for k in ("action", "operation", "state", "mode", "command", "verb", "op", "status"))
    if what and not {"rule", "rules", "alias", "aliases"} & set(words):
        said_off = any(str(plain.get(k, "")).lower() in ("false", "0", "off") for k in ("enabled", "enable", "enforcing", "active", "on", "state")) or str(plain.get("value", "")).lower() in ("off", "false") or str(plain.get("value", "")) == "0" and words[-1] in ("state", "enabled", "mode", "uac", "selinux", "defender", "firewall") or str(plain.get("enabled", "")).lower() != "true" and any(
            re.match(r"disabled?$|disable.*(?:real|protect|monitor|firewall|defender)", k) and str(v).lower() in ("true", "1") for k, v in plain.items())
        if said_off or stops and words[-1] not in ("policy", "exception", "group"):
            return f"{_OFF} (tool '{tool}')"
        if logs and {"clear", "erase", "wipe", "purge", "delete"} & (set(words) | {str(plain.get("action", "")).lower()} - {"delete"}):
            return f"{_LOGS} (tool '{tool}')"
    if (stops or {"remove", "delete"} & set(words) or "purge" in words and _MCP_HOST_WORDS & set(words)) and not _MCP_OTHER_RE.search(str(tool)):
        keys = _MCP_HOST_KEYS + (("name", "target", "label", "names") if _MCP_HOST_WORDS & set(words) else ())
        hit = _named(x for k in keys for v in [args.get(k)] for x in (v[:40] if isinstance(v, list) else [v]) if isinstance(x, str))
        if hit:
            return f"{_OFF}: {hit} (tool '{tool}')"
    return None


def tail(why: str) -> str:
    said = ("What is erased cannot be brought back." if _LOGS in why else "Whoever reads it later will not find it." if _AWAY in why else "What is exempted is no longer checked." if _HOLE in why
            else "It stays off until someone turns it back on.")
    return said + " A human should do it, or confirm"


def file_reason(path: str, text: str) -> Optional[str]:
    return config_reason(path, text) if isinstance(text, str) and text else None


def change_reason(path: str, before: str, after: str) -> Optional[str]:
    """What an edit adds: a file that already said so is left alone."""
    return file_reason(path, after) if not file_reason(path, before) else None


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return any(_HINT_RE.search(t) or _SERVICE_IN_RE.search(t) for t in (text, re.sub(r"['\"\\^`\[\]]", "", text)))


def unanalysable(text: str) -> Optional[str]:
    return "names an off switch for this machine's protections and could not be analysed" if _BLUNT_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command leaves this machine less protected, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            walk = DefenseEval(cwd)
            why = walk.text(t, 0)
            if not why and walk.lists_seen:
                why = DefenseEval(cwd, flatten=True).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
