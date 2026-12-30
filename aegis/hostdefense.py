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

import posixpath
import re
from typing import Optional

from . import agentlaunch, hostpriv
from .hostpriv import _SUB, _Cmd, _base
from .infradestroy import _ENVS, _RUNNERS, _value

_OFF = "switches off a protection of this machine"
_LOGS = "erases or stops the audit trail of this machine"
_HOLE = "exempts something from a protection of this machine"

# Firewalls, mandatory access control, antivirus / EDR and audit daemons, as
# service, process, package or launchd names.
_SERVICE = (
    r"auditd|audit|apparmor|ufw|gufw|firewalld|nftables|ip6?tables(?:-persistent|-services)?|netfilter-persistent|shorewall6?|fail2ban(?:-server)?|crowdsec(?:-[\w-]+)?|sshguard|usbguard|opensnitchd?|portmaster"
    r"|selinux-policy[\w-]*|apparmor-(?:utils|profiles)|clamav[\w-]*|clamd(?:@\w+)?|freshclam|clamonacc|maldet|rkhunter|chkrootkit|aide|tripwire|suricata|snort|psad"
    r"|(?:r?syslog|syslog-ng|rsyslogd|syslogd|systemd-journald|auditbeat)"
    r"|falcon-sensor[\w-]*|falcond?|falconctl|csagent|csfalcon\w*|crowdstrike[\w-]*|sentinel(?:one|agent|d|ctl|_agent)[\w-]*|mdatp|wdavdaemon|microsoft-defender[\w-]*"
    r"|osquery(?:d|i)?|wazuh-(?:agent|manager)|wazuhsvc|ossec[\w-]*|falco(?:-[\w-]+|ctl)?|tetragon|elastic-(?:agent|endpoint)|elasticendpoint|cbagentd|cbdaemon|cbdefense|carbonblack|cb-psc-sensor|cylance(?:svc)?"
    r"|sophos[\w-]*|sav-protect|savd|savservice|sep(?:masterservice|mobile)|symantec[\w-]*|eset[\w-]*|ekrn|kaspersky[\w-]*|avp|kesl|mcafee[\w-]*|masvc|mfe\w+|trellix[\w-]*|ds_agent|tmlisten|ntrtscan|bdsec\w*|bitdefender[\w-]*"
    r"|traps_pmd|cyserver|cortex-agent|malwarebytes|mbamservice|santad?|santactl|blockblock|lulu|little ?snitch|kolide[\w-]*"
    # Windows
    r"|windefend|wdnissvc|wdfilter|wdboot|sense|mssecflt|mpssvc|bfe|wscsvc|securityhealthservice|eventlog|sysmon(?:64|drv)?|msmpeng|mssense|nissrv"
)
_LAUNCHD = (r"com\.(?:crowdstrike|sentinelone|microsoft\.(?:wdav|dlp|fresno)|google\.santa|northpolesec\.santa|jamf|kolide|osquery|sophos|eset|kaspersky|bitdefender|malwarebytes|mcafee|trellix|symantec|vmware\.carbonblack|carbonblack|cylance|paloaltonetworks"
            r"|objective-see|elastic\.(?:agent|endpoint)|apple\.(?:alf|auditd|syslogd|logd|xprotectd?|xprotect\w*|security\.syspolicy|syspolicyd|socketfilterfw|trustd|quarantine))(?:\.[\w.-]*)?"
            r"|com\.sentinelone[\w.-]*|co\.kolide[\w.-]*|at\.obdev\.littlesnitch[\w.-]*|io\.osquery[\w.-]*|com\.facebook\.osqueryd")
_SERVICE_RE = re.compile(r"(?:%s|%s)(?:\*|\.(?:service|socket|timer|plist|sys|deb|rpm|exe))*$" % (_SERVICE, _LAUNCHD), re.IGNORECASE)
_SERVICE_IN_RE = re.compile(r"(?<![\w-])(?:%s|%s)(?![\w-])" % (_SERVICE, _LAUNCHD), re.IGNORECASE)

# verb -> regexes on the joined arguments, and why
_FW, _MAC, _AV, _OS, _SIGN, _AUDIT = ("the firewall", "mandatory access control", "malware protection", "an operating system protection", "code-signing checks", "auditing")
_TABLE = {
    "setenforce": ((r"(?i:0|permissive)$", _MAC),),
    "semanage": ((r"permissive\s+(?:.*\s)?(?:-a|--add)\b", _MAC),),
    "aa-teardown": ((r"", _MAC),), "aa-disable": ((r".", _MAC),), "aa-complain": ((r".", _MAC),),
    "apparmor_parser": ((r"(?:.*\s)?(?:-\w*[RC]\w*|--remove|--Complain)(?:\s|$)", _MAC),),
    "ufw": ((r"(?:--force\s+)?(?:disable|reset)\b", _FW), (r"default\s+allow(?:\s+(?:incoming|routed|in))?$", _FW)),
    "iptables": ((r"(?!.*(?:-t|--table)[ =]?(?:nat|mangle|raw)\b)(?:.*\s)?(?:-F|--flush)(?:\s+(?:INPUT|OUTPUT|FORWARD))?(?:\s+-\S.*)?$", _FW),
                 (r"(?:.*\s)?(?:-P|--policy)\s+(?:INPUT|FORWARD)\s+ACCEPT\b", _FW)),
    "nft": ((r"(?:.*\s)?(?:flush\s+ruleset|(?:delete|destroy|flush)\s+table\s+(?:inet|ip6?)\s+(?:filter|firewalld|firewall)\b)", _FW),),
    "firewall-cmd": ((r"(?:.*\s)?--set-default-zone[ =]trusted\b", _FW),),
    "pfctl": ((r"(?:.*\s)?-\w*d\w*(?:\s|$)", _FW), (r"(?:.*\s)?-F\s*(?:all|rules)\b", _FW)),
    "socketfilterfw": ((r"(?:.*\s)?--setglobalstate\s+(?:off|0)\b", _FW),),
    "fail2ban-client": ((r"(?:.*\s)?(?:stop\b|unban\s+--all)", _FW),),
    "auditctl": ((r"(?:.*\s)?(?:-e\s*0|-D)(?:\s|$)", _AUDIT),),
    "csrutil": ((r"(?:authenticated-root\s+)?disable\b", _OS),),
    "spctl": ((r"(?:.*\s)?(?:--(?:master|global)-disable|kext-consent\s+disable)\b", _SIGN),),
    "systemextensionsctl": ((r"(?:uninstall|reset|developer\s+on)\b", _OS),),
    "fdesetup": ((r"disable\b", "disk encryption"),),
    "mokutil": ((r"(?:.*\s)?--disable-validation\b", _SIGN),),
    "falconctl": ((r"(?:unload|uninstall)\b", _AV),), "osqueryctl": ((r"stop\b", _AUDIT),),
    "wazuh-control": ((r"stop\b", _AV),), "ossec-control": ((r"stop\b", _AV),), "savdctl": ((r"disable\b", _AV),),
    "elastic-agent": ((r"(?:uninstall|unenroll)\b", _AV),),
    "sentinelctl": ((r"(?:unload|disable|unprotect|uninstall|control\s+(?:stop|uninstall))\b", _AV),),
    "mdatp": ((r"config\s+(?:real-time-protection|passive-mode|behavior-monitoring|cloud|network-protection\s+enforcement-level)\b.*--value[ =](?:disabled|off)\b", _AV),
              (r"config\s+passive-mode\s+--value[ =]enabled", _AV)),
    "netsh": ((r"advfirewall\s+set\s+\w+\s+state\s+off\b", _FW), (r"firewall\s+set\s+opmode\s+(?:mode=)?disable", _FW)),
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
    "wevtutil": r"(?:cl|clear-log)\b|(?:sl|set-log)\b.*[/-]e(?:nabled)?:false", "clear-eventlog": r"", "remove-eventlog": r"", "log": r"erase\b",
    "auditpol": r"[/-](?:clear|remove)\b|[/-]set\b.*:disable\b",
    # freeing disk space keeps days or hundreds of megabytes
    "journalctl": r"(?:.*\s)?--vacuum-(?:time[ =](?:0|\d+ ?(?:s|sec|seconds?|m|min|minutes?|h|hours?))|size[ =](?:\d+K?|\d{1,2}M)|files[ =][01])(?:\s|$)",
}
_ERASE = {k: re.compile(v, re.IGNORECASE) for k, v in _ERASE.items()}

_MP_OFF_RE = re.compile(r"-(?:Disable(?!\w*(?:CpuThrottle|Restore))\w+)[ :]\s*(?:\$?true|1)\b|-(?:MAPSReporting|PUAProtection)[ :]\s*(?:0|Disabled)\b"
                        r"|-Enable(?:ControlledFolderAccess|NetworkProtection)[ :]\s*(?:0|Disabled)\b", re.IGNORECASE)
_MP_HOLE_RE = re.compile(r"-Exclusion(?:Path|Process|Extension|IpAddress)\b|-AttackSurfaceReductionOnlyExclusions\b", re.IGNORECASE)
# registry values: name -> the data that switches the protection off
_REG_RE = re.compile(
    r"\b(?:Disable(?:AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|OnAccessProtection|ScanOnRealtimeEnable|ScriptScanning|BlockAtFirstSeen)\b.{0,80}?(?:/d|-Value)[ :]\s*(?:0x0*)?1\b"
    r"|(?:EnableLUA|ConsentPromptBehaviorAdmin|EnableFirewall|SmartScreenEnabled|EnableSmartScreen|TamperProtection|RunAsPPL|EnableScriptBlockLogging|AmsiEnable)\b.{0,80}?(?:/d|-Value)[ :]\s*(?:(?:0x0*)?0\b|off\b))", re.IGNORECASE | re.DOTALL)
_REG_VERBS = frozenset(("reg", "set-itemproperty", "sp", "new-itemproperty", "set-item"))
_AMSI_RE = re.compile(r"amsi(?:utils|initfailed|scanbuffer|context)", re.IGNORECASE)

_SYSCTL_RE = re.compile(r"(?:^|[\s/])kernel[./](?:randomize_va_space|yama[./]ptrace_scope|kptr_restrict|dmesg_restrict|unprivileged_bpf_disabled|modules_disabled)\s*=\s*0\b")
_SYSCTL_FILE_RE = re.compile(r"/proc/sys/kernel/(?:randomize_va_space|yama/ptrace_scope|kptr_restrict|dmesg_restrict)$|/sys/fs/selinux/enforce$|/selinux/enforce$")
_BOOT_RE = re.compile(r"(?:^|[\s\"'=])(?:selinux=0|enforcing=0|apparmor=0|audit=0|lsm=(?=[\s\"']|$)|module\.sig_enforce=0|lockdown=none|nokaslr|mitigations=off)(?![\w.])")

# file -> (settings that keep a protection off, why)
_CONFIGS = tuple((re.compile(p, re.IGNORECASE), re.compile(s, re.MULTILINE | re.IGNORECASE), w) for p, s, w in (
    (r"(?:^|/)etc/(?:selinux/config|sysconfig/selinux)$", r"(?:^\s*|/\s*|['\"])SELINUX=(?:disabled|permissive)\b", _MAC),
    (r"(?:^|/)etc/ufw/ufw\.conf$", r"(?:^\s*|/\s*|['\"])ENABLED=no\b", _FW),
    (r"(?:^|/)etc/default/ufw$", r"DEFAULT_INPUT_POLICY=\W{0,3}ACCEPT", _FW),
    (r"(?:^|/)etc/(?:sysctl\.conf|sysctl\.d/[^/]+)$", _SYSCTL_RE.pattern, _OS),
    (r"(?:^|/)etc/(?:default/grub(?:\.d/[^/]+)?|kernel/cmdline|grub\.d/[^/]+)$|(?:^|/)boot/(?:grub2?/|loader/entries/|efi/).+", _BOOT_RE.pattern, _OS),
    (r"(?:^|/)etc/audit/(?:audit\.rules|rules\.d/[^/]+)$", r"(?:^\s*|/\s*|['\"])-e\s+0\b", _AUDIT),
))
_LOG_RE = re.compile(
    r"/var/log/(?:audit(?:/(?:audit\.log)?[^/]*)?|auth\.log|secure|syslog|messages|[wb]tmp|lastlog|faillog|sudo\.log|journal(?:/.*)?|kern\.log|system\.log|sudo-io(?:/.*)?)/?$|/var/(?:run|log)/utmp$|/run/utmp$|/var/audit(?:/[^/]*)?$"
    r"|^(?:~|\x02?\$?\{?HOME\}?|/root|/home/[^/]+|/Users/[^/]+)/\.(?:bash|zsh|sh|python|fish)_history$")
_REMOVERS = frozenset(("rm", "unlink", "shred", "srm", "truncate", "wipe", "remove-item", "ri", "del", "erase", "clear-content"))
_OVER = frozenset(("cp", "mv", "ln", "install", "move"))

_STOPS = frozenset(("stop", "disable", "mask", "kill", "try-stop", "revert"))
_MANAGERS = {  # package manager -> words that remove
    "apt": "remove purge autoremove", "apt-get": "remove purge autoremove", "aptitude": "remove purge", "dnf": "remove erase autoremove", "yum": "remove erase autoremove",
    "zypper": "remove rm", "apk": "del", "brew": "uninstall remove rm", "snap": "remove disable stop", "choco": "uninstall", "winget": "uninstall remove", "scoop": "uninstall",
    "microdnf": "remove", "rpm-ostree": "uninstall override", "port": "uninstall",
}
_MANAGERS = {k: frozenset(v.split()) for k, v in _MANAGERS.items()}
_KILLERS = frozenset(("pkill", "killall", "killall5", "kill", "skill", "taskkill", "stop-process", "spps"))
_PIDS = frozenset(("pidof", "pgrep", "get-process", "ps"))
_SC = frozenset(("sc", "net", "net1"))
_PS_SERVICE = frozenset(("stop-service", "spsv", "set-service", "remove-service", "suspend-service"))
_LAUNCHCTL = frozenset(("unload", "bootout", "remove", "disable", "stop", "kill"))
_SERVICES = frozenset(("systemctl", "service", "rc-service", "invoke-rc.d", "rc-update", "update-rc.d", "chkconfig", "initctl", "sv", "launchctl"))

_OWN = (frozenset(_TABLE) | frozenset(_ERASE) | _REG_VERBS | _REMOVERS | _OVER | frozenset(_MANAGERS) | _KILLERS | _PIDS | _SC | _PS_SERVICE | _SERVICES
        | frozenset(("set-mppreference", "add-mppreference", "rpm", "dpkg", "pacman", "sysctl", "grubby", "xattr", "unblock-file", "defaults", "fltmc", "get-service", "sed", "gsed", "perl", "dd", "tee", "kernelstub")))
VERBS = _OWN | _RUNNERS | _ENVS | agentlaunch._LAUNCHERS | frozenset(("cross-env", "cross-env-shell"))

_HINT_RE = re.compile(
    r"mppreference|quarantine|unblock-file|selinux|/(?:log|audit|utmp)|_history|sysctl|proc/sys/kernel|kext-consent|amsi|grub|kernel/cmdline|etc/(?:ufw|audit|default)|log\s+erase|\breg(?:\.exe)?\s+add|itemproperty"
    r"|\b(?:npm|pnpm|yarn|bun)\b|(?<![\w-])(?:%s)(?![\w-])" % "|".join(re.escape(v) for v in sorted((set(_TABLE) | set(_ERASE)) - {"log"})), re.IGNORECASE)
# enough on its own to ask about text that is too long or tangled to read
_BLUNT_RE = re.compile(
    r"\bsetenforce\s+0\b|\bufw\s+(?:--force\s+)?(?:disable|reset)\b|\bip6?tables\s+-F\b|\bnft\s+flush\s+ruleset\b|DisableRealtimeMonitoring|\bcsrutil\s+disable\b|--(?:master|global)-disable\b|\baa-teardown\b|\bauditctl\s+-[eD]"
    r"|\bwevtutil\s+(?:cl|clear-log)\b|advfirewall\s+set\s+\w+\s+state\s+off|\bamsiInitFailed\b"
    r"|\b(?:systemctl|service|launchctl|pkill|killall|taskkill|sc|net|stop-service)\s[^\n;|&]{0,80}(?<![\w-])(?:auditd|apparmor|firewalld|falcon-sensor|windefend|mdatp|crowdstrike|sentinelone|fail2ban)\b", re.IGNORECASE)


def _service(word: str) -> str:
    """The protection a unit, process, package or path names, or ''."""
    name = posixpath.basename(word.replace("\\", "/").rstrip("/")).strip("^$'\"")
    name = re.sub(r"(?<=\w)(?:[:=]).*$", "", name) if not name.startswith("-") else name
    return name if _SERVICE_RE.match(name) else ""


def _named(words) -> str:
    return next(filter(None, map(_service, words)), "")


def _off(what: str, how: str) -> str:
    return f"{_OFF}: {what} (`{how[:80]}`)"


def _erases(path: str) -> bool:
    return bool(_LOG_RE.search(re.sub(r"/{2,}", "/", path)))


def config_reason(path: str, text: str) -> Optional[str]:
    """Why a settings file with this content keeps a protection off."""
    path = re.sub(r"/{2,}", "/", str(path or "").replace("\\", "/"))
    for where, setting, what in _CONFIGS:
        if where.search(path):
            body = "\n".join(ln for ln in text[:hostpriv.MAX_SCAN].splitlines() if not ln.lstrip().startswith("#"))
            if setting.search(body):
                return _off(what, posixpath.basename(path))
    return None


class DefenseEval(agentlaunch.AgentEval):
    VERBS = VERBS
    PACKAGES: dict = {}
    FLOOD = "runs too many nested commands to analyse and names this machine's protections"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.hunted = ""                             # `pidof auditd`: whose process id is at hand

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
        for o in outs:
            path = self.path(o)
            if _erases(path) and not c.appends:
                return f"{_LOGS} (`> {o[:80]}`)"
            said = self.said(c.words[1:], c)
            if _SYSCTL_FILE_RE.search(path) and re.search(r"(?:^|\s)0\s*$", said.replace("\\n", " ")):
                return _off(_MAC if "selinux" in path else _OS, "> " + o)
            why = config_reason(path, said)
            if why:
                return why
        return None

    def path(self, word: str) -> str:
        word = re.sub(r"[\x02\x04]", "$", word)
        return word if word[:1] in "/~$" or not self.cwd or not word else posixpath.normpath(posixpath.join(self.cwd, word))

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        verb = re.sub(r"\.(?:cmd|bat|ps1)$", "", verb)
        self.work += 100
        if _AMSI_RE.search(verb) or verb.startswith("[") and _AMSI_RE.search(" ".join(args[:20])):
            return _off(_AV, "AMSI")
        if verb in _OWN:
            why = self.judge(verb, [a for a in args if a != "--"], c)
            if why:
                return why
            if verb not in _ENVS | _RUNNERS | agentlaunch._LAUNCHERS:
                return None
        if verb == "cat" and len(args) < 9:          # `kill $(cat /run/auditd.pid)`
            self.hunted = _named(a[:-4] for a in args if a.endswith(".pid")) or self.hunted
        if _service(verb) and args[:1] in (["stop"], ["disable"]):          # /etc/init.d/auditd stop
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
            return _off(_OS, f"{verb} {said}") if _REG_RE.search(said) and not (verb == "reg" and args[:1] != ["add"]) else None
        if verb in _SERVICES | _SC | _PS_SERVICE:
            return self.service(verb, args)
        if verb in _PIDS:
            self.hunted = _named(args) or self.hunted
            return None
        if verb in _KILLERS:
            return self.kills(verb, args, c)
        if verb in _MANAGERS or verb in ("rpm", "dpkg", "pacman"):
            return self.removes(verb, args)
        if verb in ("sysctl", "grubby", "kernelstub"):
            hit = (_SYSCTL_RE if verb == "sysctl" else _BOOT_RE).search(said if verb == "sysctl" else re.sub(r"--remove-args[ =]\S+", "", said))
            return _off(_OS, f"{verb} {said}") if hit else None
        if verb == "xattr":
            hit = "com.apple.quarantine" in args and any(re.match(r"-[a-z]*d", a) for a in args)
            return f"{_HOLE}: {_SIGN} (`xattr -d com.apple.quarantine`)" if hit else None
        if verb == "unblock-file":
            return f"{_HOLE}: {_SIGN} (`Unblock-File`)"
        if verb == "defaults":
            hit = args[:1] == ["write"] and re.search(r"LSQuarantine\s+(?:-bool(?:ean)?\s+)?(?:false|no|0)\b|com\.apple\.alf\s+globalstate\s+(?:-int\s+)?0\b", said, re.IGNORECASE)
            return _off(_SIGN if "LSQ" in said else _FW, "defaults " + said) if hit else None
        if verb == "fltmc":
            return _off(_AV, "fltmc " + said) if args[:1] == ["unload"] and _named(args[1:]) else None
        return self.writes(verb, args, c)

    def service(self, verb: str, args: list) -> Optional[str]:
        words = [a for a in args if not a.startswith("-")]
        low = [w.lower() for w in words]
        if verb == "systemctl":
            hit = low[:1] and low[0] in _STOPS and _named(words[1:])
        elif verb == "launchctl":
            hit = low[:1] and low[0] in _LAUNCHCTL and _named(words[1:])
        elif verb in ("rc-update", "initctl", "sv"):
            hit = low[:1] and low[0] in ("del", "delete", "stop", "down", "force-stop", "d", "exit") and _named(words[1:])
        elif verb in ("sc", "net", "net1"):
            words = words[1:] if words and words[0].startswith("//") else words
            low = [w.lower() for w in words]
            hit = low[:1] and (low[0] in ("stop", "delete", "pause") or low[0] == "config" and re.search(r"start=\s*(?:disabled|demand)", " ".join(low))) and _named(words[1:])
        elif verb in _PS_SERVICE:
            off = verb != "set-service" or re.search(r"\b(?:disabled|manual|stopped)\b", " ".join(low))
            hit = off and _named(p for a in args for p in a.split(","))
        else:                                        # service auditd stop, chkconfig auditd off
            hit = {"stop", "off", "disable", "remove", "defaults-disabled"} & set(low[1:] + low[:1]) and _named(words)
        return _off(str(hit), f"{verb} {' '.join(args)}") if hit else None

    def kills(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if any(a in ("-0", "-l", "-L") for a in args[:3]) or verb == "kill" and "-s" in args and "0" in args:
            return None
        if any(re.match(r"-(?:HUP|SIGHUP|1|USR[12]|SIGUSR[12])$", a) for a in args):
            return None                              # reload, rotate
        if verb == "kill":
            hit = self.hunted if c.piped or any(_SUB in a for a in args) or any(re.search(r"\$\{?\w", a) for a in args) else ""
            hit = hit or next((s for a in args for s in [_service(re.sub(r"^.*/|\.pid.*$", "", a))] if s and not a.isdigit()), "")
        else:
            hit = _named(p for a in args for p in a.split(",")) or next((m.group(0) for a in args if verb == "pkill" for m in [_SERVICE_IN_RE.search(a)] if m and "/" in a), "")
        return _off(hit, f"{verb} {' '.join(args)}".replace(_SUB, "..")) if hit else None

    def removes(self, verb: str, args: list) -> Optional[str]:
        words = [a for a in args if not a.startswith("-")]
        if verb in ("rpm", "dpkg", "pacman"):
            rx = {"rpm": r"-e|--erase", "dpkg": r"-[rP]$|--(?:remove|purge)", "pacman": r"-R|--remove"}[verb]
            gone = any(re.match(rx, a) for a in args)
        else:
            gone, words = bool(words) and words[0] in _MANAGERS[verb], words[1:]
            if {"-s", "--simulate", "--just-print", "--no-act", "--assumeno"} & set(args):
                gone = False
        hit = gone and _named(words)
        return _off(hit, f"{verb} {' '.join(args)}") if hit else None

    def writes(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """The logs, and the settings files, named as operands."""
        names = [a for a in args if not a.startswith("-") and len(a) < 4096]
        paths = [self.path(a[3:] if verb == "dd" and a.startswith("of=") else a) for a in names]
        in_place = verb in ("sed", "gsed", "perl") and any(re.match(r"-[a-zA-Z]*i|--in-place", a) for a in args)
        if verb in _REMOVERS:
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
            said = "\n".join(self.replacement(a) for a in args) if in_place else self.said([], c)
            for p in paths:
                if verb == "tee" and _SYSCTL_FILE_RE.search(p) and re.search(r"(?:^|\s)0\s*$", said):
                    return _off(_MAC if "selinux" in p else _OS, "tee " + p)
                why = config_reason(p, said)
                if why:
                    return why
        return None

    @staticmethod
    def replacement(script: str) -> str:
        """The new text of `s/old/new/`: the old text is what goes away."""
        m = re.match(r"[^s]{0,80}s([/|#,@:!%])", script)
        if not m:
            return script
        parts = script[m.end():].split(m.group(1))
        return "\n".join(parts[1:2]).replace("\\1", "").replace("&", "")


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that patches the Windows script scanner."""
    if re.search(r"amsiInitFailed|AmsiScanBuffer", src) and re.search(r"SetValue|VirtualProtect|WriteProcessMemory|Marshal", src):
        return _off(_AV, "AMSI")
    return None


# ------------------------------------------------- MCP tools and file edits ---
_MCP_STOP = frozenset(("disable", "stop", "kill", "uninstall", "remove", "off", "deactivate", "pause", "terminate", "bypass", "suspend"))
_MCP_WHAT_RE = re.compile(r"firewall|defender|antivirus|anti_virus|selinux|apparmor|gatekeeper|auditd|audit_?log(?:ging|s)?|event_?logs?|real_?time_?protection|filevault|bitlocker|smart_?screen|(?<![a-z])(?:edr|sip|uac)(?![a-z])", re.IGNORECASE)


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`disable_firewall`, `set_firewall_state {enabled: false}`, `service_control {name: auditd, action: stop}`"""
    op = str(tool or "").split("__")[-1][:300]
    snake = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", op).lower().replace("-", "_")
    words = snake.split("_")
    if words[0] in ("list", "get", "describe", "read", "search", "show", "check", "status"):
        return None
    what, plain = _MCP_WHAT_RE.search(snake), {str(k).lower(): v for k, v in args.items() if isinstance(v, (str, bool, int))}
    stops = bool(_MCP_STOP & set(words)) or any(str(plain.get(k, "")).lower() in _MCP_STOP | {"disabled"} for k in ("action", "operation", "state", "command", "verb", "op", "status"))
    if what and words[-1] not in ("rule", "rules", "policy", "exception", "group"):
        if stops or any(k in plain and str(plain[k]).lower() in ("false", "0", "off") for k in ("enabled", "enable", "active", "on", "state")):
            return f"{_OFF} (tool '{tool}')"
        if {"clear", "erase", "wipe", "purge", "delete"} & set(words) and "log" in what.group(0).lower():
            return f"{_LOGS} (tool '{tool}')"
    if stops:
        hit = _named(str(plain[k]) for k in ("name", "service", "service_name", "servicename", "unit", "process", "process_name", "processname", "package", "target", "label") if k in plain)
        if hit:
            return f"{_OFF}: {hit} (tool '{tool}')"
    return None


def file_reason(path: str, text: str) -> Optional[str]:
    return config_reason(path, text) if isinstance(text, str) and text else None


def change_reason(path: str, before: str, after: str) -> Optional[str]:
    """What an edit adds: a file that already said so is left alone."""
    return file_reason(path, after) if not file_reason(path, before) else None


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return any(_HINT_RE.search(t) or _SERVICE_IN_RE.search(t) for t in (text, re.sub(r"['\"\\^`]", "", text)))


def unanalysable(text: str) -> Optional[str]:
    return "names an off switch for this machine's protections and could not be analysed" if _BLUNT_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command leaves this machine less protected, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = DefenseEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
