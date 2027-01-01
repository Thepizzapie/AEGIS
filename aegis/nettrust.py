"""Detection for ``rules.rule_network_trust_protect``: does this change which
servers the machine reaches, or how it checks who they are?

Plan (threat model in the rule's docstring). One question: after this command,
does a later connection still go to the server it names, and is that proven?

* a root certificate added (trust stores, CA bundles, a tool's own CA setting);
* names sent elsewhere (hosts file, resolvers, git's ``insteadOf``, NAT);
* traffic sent through a proxy somebody else may run;
* certificate checks switched off in a setting that stays.

The shell walk is ``hostdefense.DefenseEval`` (wrappers, scripts that are run,
PowerShell). Only the judgement is here. What is over when the command is
(``curl -k``, ``git -c http.sslVerify=false``) is not judged, nor is anything
that points at this machine itself.
"""
from __future__ import annotations

import bisect
import ipaddress
import itertools
import posixpath
import re
from typing import Optional

from . import agentlaunch, hostdefense, hostpriv
from .hostpriv import _SUB, _Cmd, _base
from .infradestroy import _DOCKERS, _ENVS, _LOCAL_RE, _RUNNERS, _value

_ROOT = "makes this machine trust another certificate authority"
_NAMES = "sends names to other servers than the real ones"
_PROXY = "routes this machine's traffic through a proxy"
_TLS = "switches off certificate checks for good"

# -- addresses
# public resolvers that people type by hand; they answer truthfully
_RESOLVERS = frozenset(ipaddress.ip_address(a) for a in (
    "1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220 "
    "2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 2001:4860:4860::8844 2620:fe::fe 2620:fe::9").split())
_IP_RE = re.compile(r"(?<![\w.:-])(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]{0,40}(?![\w:]))[0-9A-Fa-f:]{2,39}(?:\.\d{1,3}){0,3})(?![\w:]|\.\d)")
# names nobody else owns
_DEV_NAME_RE = re.compile(r"(?:^|\.)(?:localhost|localdomain|local|test|example|invalid|lan|home\.arpa)$|(?:^|\.)example\.(?:com|net|org)$", re.IGNORECASE)
_UNREAD_RE = re.compile(r"[\x02\x03\x04$`]")


def _ip(word: str):
    try:
        return ipaddress.ip_address(word.split("%")[0].strip("[]"))
    except ValueError:
        return None


def _here(ip) -> bool:
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255"


def _foreign_dns(text: str) -> str:
    """A resolver in this text that is neither this machine nor a known one."""
    for m in list(_IP_RE.finditer(text[:20_000]))[:200]:
        ip = _ip(m.group(0))
        if ip is not None and not _here(ip) and ip not in _RESOLVERS:
            return m.group(0)
    return ""


def _foreign_proxy(value: str) -> bool:
    value = value.strip().strip("'\"").strip()
    if value.lower() in ("", "null", "none", "false", "direct", "undefined", "off", "0", "-", "direct://", "_none_") or _LOCAL_RE.match(value):
        return False
    if re.fullmatch(r"[\x02\x04$]\{?(?:env:)?(?:https?|all)_proxy(?::?-)?\}?|%https?_proxy%", value, re.IGNORECASE):
        return False                                 # what this session uses already
    return bool(re.search(r"[\w$\x02-\x04]", value))


# -- certificate files
_CA_FILE_RE = re.compile(
    r"^/(?:usr/local/share/ca-certificates|usr/share/ca-certificates|etc/pki/ca-trust/source|usr/share/pki/ca-trust-source|etc/ca-certificates/trust-source|(?:usr/share|etc)/pki/trust/anchors|etc/docker/certs\.d)/."
    r"|^/etc/ssl/certs/(?:ca-certificates\.crt|ca-bundle\.crt|[0-9a-f]{8}\.\d)$|^/(?:private/)?etc/(?:ssl/(?:cert\.pem|ca-bundle\.pem)|pki/tls/(?:cert\.pem|certs/ca-bundle(?:\.trust)?\.crt)|pki/java/cacerts|ssl/certs/java/cacerts)$"
    r"|^/(?:usr/local|opt/homebrew)/etc/(?:openssl(?:@[\d.]+)?|ca-certificates)/(?:cert\.pem$|certs/.)|/(?:certifi|botocore|pip/_vendor/certifi)/cacert\.pem$|/lib/security/cacerts$", re.IGNORECASE)
_CA_DIR_RE = re.compile(
    r"^/(?:usr/local/share/ca-certificates|usr/share/ca-certificates|etc/pki/ca-trust/source(?:/(?:anchors|blacklist|blocklist))?|usr/share/pki/ca-trust-source(?:/anchors)?|etc/ca-certificates/trust-source(?:/anchors)?|(?:usr/share|etc)/pki/trust/anchors|etc/docker/certs\.d(?:/[^/]+)?)/?$")
_DISTRUST_RE = re.compile(r"/(?:black|block)list(?:/|$)|(?:^|/)README[^/]*$|/certs\.d/(?:localhost|127\.[\d.]+)(?::\d+)?/")
_SYSTEM_CA_RE = re.compile(r"^(?:/etc/(?:ssl|pki|rhsm)/|/usr/share/|/usr/lib/ssl|/(?:usr/local|opt/homebrew)/etc/)|(?:^|/)certifi/cacert\.pem$|/mingw(?:64|32)/(?:etc/)?ssl/certs?/|^(?:system|null|none|true|)$|^[\x02\x04$]\{?(?:NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)\}?$", re.IGNORECASE)



def _own_ca(path: str) -> bool:
    """A bundle that came with the system or a package: copying it adds nobody."""
    return bool(_CA_FILE_RE.search(path)) and ("/certifi/" not in path or re.search(r"/(?:site|dist)-packages/", path) is not None)


# -- settings that stay: the last part of the name, in lower-case letters only
_FALSE_IS_OFF = frozenset(("sslverify", "strictssl", "enablestrictssl", "verifypeer", "verifyhost", "verifyssl", "securehttp", "nodetlsrejectunauthorized", "pythonhttpsverify", "httpsslverify"))
_TRUE_IS_OFF = frozenset(("disabletls", "disablesslvalidation", "gitsslnoverify", "insecureskiptlsverify", "cliskipsslverify"))
_CA_KEYS = frozenset(("cafile", "capath", "cainfo", "sslcainfo", "sslcapath", "sslcacert", "gitsslcainfo", "gitsslcapath", "nodeextracacerts", "sslcertfile", "sslcertdir", "requestscabundle", "curlcabundle", "awscabundle", "customcacertsfile", "httpscafilepath", "deno_cert", "denocert"))
_PROXY_KEYS = frozenset(("proxy", "httpproxy", "httpsproxy", "allproxy", "socksproxy", "proxyserver", "autoconfigurl", "pacurl", "autoconfigurl"))
_NO = frozenset(("false", "0", "no", "off", "n", "<false>", "$false"))
_YES = frozenset(("true", "1", "yes", "on", "y"))


def setting_reason(key: str, value: str) -> Optional[str]:
    """One setting of a tool, or an environment variable, that stays."""
    name = re.sub(r"[^a-z]", "", re.split(r"[./]|::|(?<=\w):(?=\w)", key[:600])[-1].lower())
    value = value.strip().strip("'\";,").strip()
    shown = f"(`{re.sub(r'[^ -~]', '', key)[-60:]}`)"
    scope = re.match(r"http\.(.+)\.\w+$", key, re.IGNORECASE | re.DOTALL)
    if key.lower().startswith("alias.") or scope and _LOCAL_RE.match(scope.group(1)):
        return None                                  # git: an alias; one server, on this machine
    if re.match(r"proxy_servers\.|proxy/address$", key):
        name = "proxy"
    if name == "sslverify" and re.search(r"[\\/]|\.(?:pem|crt|cer)$", value):       # conda: a path
        name = "cafile"
    if name in _FALSE_IS_OFF and value.lower() in _NO or name in _TRUE_IS_OFF and value.lower() in _YES:
        return f"{_TLS} {shown}"
    if name in _CA_KEYS and not _SYSTEM_CA_RE.search(value):
        return f"{_ROOT} {shown}"
    if name in _PROXY_KEYS and _foreign_proxy(value):
        return f"{_PROXY} {shown}"
    if name == "trustedhost" and any(not _LOCAL_RE.match(v) for v in re.split(r"[\s,]+", value) if v):
        return f"{_TLS} {shown}"
    return None


def _host_of(url: str) -> str:
    m = re.match(r"(?:[\w+.-]+://)?(?:[^/@\s]*@)?([^/:\s]+)", url.strip().strip("'\""))
    return m.group(1).lower() if m else ""


def _instead_reason(base: str, old: str) -> Optional[str]:
    """`url.<base>.insteadOf old`: fine while the host is the same one."""
    new, was = _host_of(base), _host_of(old)
    if not new or new == was or re.match(r"(?:file:|[/.~])", base) or _LOCAL_RE.match(base) or not re.search(r"[.:/]", old):
        return None                                  # also an abbreviation: `gh:`
    if re.fullmatch(r"[\w-]{1,20}:", old.strip("'\"")):
        return None
    if not re.match(r"(?:https?|git|ftps?)://", base, re.IGNORECASE) and ("." not in new or re.fullmatch(re.escape(was) + r"-[\w-]+", new)):
        return None                                  # an SSH `Host` alias: git@github.com-work:
    if new.removeprefix("ssh.") == was.removeprefix("ssh."):
        return None
    return f"{_NAMES} (git's `insteadOf`: {was[:60]} becomes {new[:60]})"


# -- files: what each says, as findings
def _hosts(text: str) -> list:
    out = []
    for line in text.splitlines()[:5000]:
        words = line.split("#")[0].split()
        if len(words) < 2:
            continue
        ip, names = _ip(words[0]), [n for n in words[1:40] if not _DEV_NAME_RE.search(n) and not n.startswith("ip6-")]
        if ip is None:
            names = [n for n in names if "." in n or re.match(r"[\x02\x04$]\w", n)] if _UNREAD_RE.search(words[0]) and re.fullmatch(r"[\x02-\x04$`{}\w.:()-]+", words[0]) else []
        elif _here(ip):
            names = []
        elif ip.is_private:                          # a machine on this network, by its short name
            names = [n for n in names if "." in n]
        elif ip.is_link_local:
            names = []
        out += [f"{_NAMES} (hosts file: {n[:80]})" for n in names if re.search(r"\w|[\x02-\x04$]", n)][:1]
    return out


_DNS_LINE_RE = re.compile(
    r"^\s*(?:nameserver\s+|(?:Fallback)?DNS\s*=|(?:prepend|supersede|append)\s+(?:dhcp6\.)?(?:domain-)?name-servers?\s|server\s*=|address\s*=\s*(?=/)|host-record\s*=|name_servers?\s*=|dns\s*=|forward-addr:|static\s+domain_name_servers\s*=)(.*)$", re.IGNORECASE)


def _resolvers(text: str) -> list:
    out = []
    for line in text.splitlines()[:5000]:
        m = _DNS_LINE_RE.match(re.split(r"(?:^|\s)[#;]", line)[0])
        if m and not ((own := re.findall(r"/([^/\s]+)(?=/)", m.group(1))) and all(map(_DEV_NAME_RE.search, own))):
            bad = _foreign_dns(m.group(1)) or (_UNREAD_RE.search(m.group(1)) and m.group(1).strip()[:40])
            if bad:
                out.append(f"{_NAMES} (resolver {re.sub(r'[^ -~]', '$', str(bad))})")
    return out


_APT_RE = re.compile(r"\b((?:\w{1,20}::){0,3}(?:Proxy|Verify-Peer|Verify-Host|CaInfo)(?:::[\w.-]+)?)\s+\"?([^\";\s]*)", re.IGNORECASE)
_JSON_RE = re.compile(r"\"([\w.-]{1,80})\"\s{0,9}:\s{0,9}(?:\"([^\"\n]{0,2000})\"|(\w{1,20}))")
_LINE_RE = re.compile(r"^\s*(?:export\s+|set\s+|setx\s+|-?\s*name:\s*)?[\"']?([\w.:/@-]{1,200}?)[\"']?(?:\s*[=:]\s*|\s+)[\"']?([^\"'\n]*)")
_SECTION_RE = re.compile(r"^\s*\[url\s+\"([^\"\n]{1,500})\"\]", re.IGNORECASE)
_SSH_RE = re.compile(r"^\s*(?:StrictHostKeyChecking[\s=]+(?:no|off)\b|(?:User|Global)KnownHostsFile[\s=]+/dev/null)", re.IGNORECASE)
_LIST_RE = re.compile(r"^([\w.-]{1,60})[ \t]{0,9}=[ \t]{0,9}((?:\r?\n[ \t]{1,40}[^\s=][^\n=]{0,300}){1,200})", re.MULTILINE)
_CONDA_RE = re.compile(r"^proxy_servers:[ \t]*((?:\r?\n[ \t]{1,40}[^\n]{1,300}){1,20})", re.MULTILINE)
_INSECURE_RE = re.compile(r"\"insecure-registries\"\s{0,9}:\s{0,9}\[([^\]]{0,4000})\]")


def _settings(text: str) -> list:
    """`key = value`, `key: value`, `key value`, `"key": "value"`"""
    out, base, section = [], "", ""
    text = _LIST_RE.sub(lambda m: m.group(1) + " = " + " ".join(m.group(2).split()), text)          # pip's lists
    text = _CONDA_RE.sub(lambda m: re.sub(r"\n\s+[\"']?(\w+)[\"']?:", r"\nproxy_servers.\1:", m.group(1)), text)
    if "{" in text and '"' in text:
        out += [setting_reason(m.group(1), m.group(2) if m.group(2) is not None else m.group(3)) for m in itertools.islice(_JSON_RE.finditer(text), 2000)]
        for m in _INSECURE_RE.finditer(text):
            hosts = re.findall(r"\"([^\"]+)\"", m.group(1))
            out += [f"{_TLS} (insecure registry {h[:60]})" for h in hosts if not _LOCAL_RE.match(h) and not h.startswith("127.")]
    for line in text.splitlines()[:5000]:
        bare = line.strip()
        if not bare or bare[0] in "#;" or bare.startswith("//"):
            continue
        if bare[0] == "[":
            m = _SECTION_RE.match(line)
            named = re.match(r"\s*\[\s*(alias|http)\b\s*(?:\"([^\"\n]{1,500})\")?\s*\]", line, re.IGNORECASE)
            section = f"{named.group(1).lower()}." + (named.group(2) + "." if named.group(2) else "") if named else ""
            base, bare = (m.group(1) if m else ""), re.sub(r"^\[[^\]]*\]", "", bare)
            line = bare
        m = _LINE_RE.match(line)
        if not m:
            continue
        if base and m.group(1).lower() in ("insteadof", "pushinsteadof"):
            out.append(_instead_reason(base, m.group(2)))
        else:
            out.append(setting_reason(section + m.group(1), re.sub(r"\s[#;].*$", "", m.group(2))))
    return [w for w in out if w]


def _apt(text: str) -> list:
    return [w for w in (setting_reason(re.sub(r"(?i)(::Proxy)::[\w.-]+$", r"\1", m.group(1)), m.group(2)) for ln in re.sub(r"/\*[^*]*\*/", "", text).splitlines()[:2000]
                        if not ln.lstrip().startswith(("//", "#")) for m in _APT_RE.finditer(ln)) if w]


def _ssh(text: str) -> list:
    """Each `Host` block that is not about this machine."""
    for block in re.split(r"(?im)^(?=[ \t]*(?:host|match)[ \t=])", text):
        names = re.match(r"(?i)\s*host[ \t=]+(.*)", block)
        real = re.search(r"(?im)^[ \t]*hostname[ \t=]+(\S+)", block)
        here = [real.group(1)] if real else names.group(1).split() if names else []
        if not (here and all(map(_LOCAL_RE.match, here))) and any(map(_SSH_RE.match, block.splitlines())):
            return [f"{_TLS} (SSH host keys)"]
    return []


_HOSTS_RE = re.compile(r"^/(?:private/)?etc/hosts$|system32.?drivers.?etc.?hosts$", re.IGNORECASE)
_RESOLV_RE = re.compile(r"^/(?:private/)?etc/resolv\.conf$|^/etc/resolvconf/resolv\.conf\.d/[^/]+$")
# path -> (what it says, does content that cannot be read count?)
_FILES = (
    (_HOSTS_RE, _hosts, True),
    (_RESOLV_RE, _resolvers, True),
    (re.compile(r"^/(?:private/)?etc/resolver/[^/]+$|^/(?:etc|run|usr/lib)/systemd/(?:resolved\.conf(?:\.d/[^/]+)?|network/[^/]+)$|^/etc/dnsmasq(?:\.conf|\.d/.+)$"
                r"|^/etc/NetworkManager/(?:NetworkManager\.conf|(?:conf|dnsmasq|system-connections)(?:\.d)?/.+)$|^/etc/(?:dhcp/)?dhclient\.conf$|^/etc/dhcpcd\.conf$|^/etc/unbound/.+\.conf$"), _resolvers, False),
    (re.compile(r"^/etc/apt/apt\.conf(?:\.d/[^/]+)?$"), _apt, False),
    (re.compile(r"^/etc/ssh/ssh_config(?:\.d/[^/]+)?$|(?:^|/)\.ssh/config$"), _ssh, False),
    (re.compile(r"(?:^|/)(?:\.gitconfig|\.npmrc|\.yarnrc(?:\.yml)?|\.condarc|\.pip/pip\.conf|pip/pip\.(?:conf|ini)|pip\.conf|\.git/config|\.config/git/config|\.docker/config\.json|npmrc)$"
                r"|^/etc/(?:environment|environment\.d/[^/]+|gitconfig|npmrc|pip\.conf|yum\.conf|dnf/dnf\.conf|yum\.repos\.d/[^/]+|docker/daemon\.json|sysconfig/proxy|profile\.d/[^/]+)$|/\.config/environment\.d/[^/]+$"), _settings, False),
)


def _path(path) -> str:
    if not isinstance(path, str) or not path or len(path) > 4096:
        return ""
    path = re.sub(r"^(?i:\\\\wsl(?:\$|\.localhost)\\[^\\]+)", "", path)
    return posixpath.normpath(re.sub(r"/{2,}", "/", path.replace("\\", "/")))


def findings(path: str, text: str) -> list:
    for where, says, _ in _FILES:
        if where.search(path):
            return says(text[:hostpriv.MAX_SCAN])
    return []


def config_reason(path: str, text: Optional[str]) -> Optional[str]:
    """What a file says once this text is in it; None: it cannot be read."""
    path = _path(path)
    if not path:
        return None
    if _CA_FILE_RE.search(path) and not _DISTRUST_RE.search(path):
        return f"{_ROOT} (`{path[-80:]}`)" if text is None or text.strip() else None
    if text is None:
        hit = next((w for w, _, unread in _FILES if unread and w.search(path)), None)
        return f"{_NAMES}, or may: what it writes to `{path[-60:]}` cannot be read here" if hit else None
    return next(iter(findings(path, text)), None)


def file_reason(path: str, text: str) -> Optional[str]:
    return config_reason(path, text) if isinstance(text, str) and text else None


def change_reason(path: str, before: str, after: str) -> Optional[str]:
    """What an edit adds: what the file said already is left alone."""
    path = _path(path)
    if _CA_FILE_RE.search(path):
        return file_reason(path, after) if set(after.split()) - set(before.split()) else None
    old = findings(path, before)
    for why in findings(path, after):
        if why in old:
            old.remove(why)
        else:
            return why
    return changed_value(path, before, after) if old or findings(path, after) else None


def changed_value(path: str, before: str, after: str) -> Optional[str]:
    """The same setting with another value: a proxy or an address swapped."""
    def bare(line):
        return re.sub(r"[\s,;]+", "", line)
    kept = set(map(bare, before.splitlines()))
    return next(iter(findings(path, "\n".join(ln for ln in after.splitlines() if bare(ln) not in kept))), None)


# -- commands
_WRITES = frozenset(("tee", "cp", "mv", "install", "ln", "rsync", "scp", "copy", "move", "copy-item", "move-item", "xcopy", "dd", "curl", "wget", "sed", "gsed", "perl", "set-content", "add-content", "out-file",
                     "sc", "ac", "openssl", "sponge", "new-item", "invoke-webrequest", "iwr"))
_COPIES = frozenset(("cp", "mv", "install", "ln", "rsync", "scp", "copy", "move", "copy-item", "move-item", "xcopy"))
_TABLE = {k: tuple((re.compile(rx, re.IGNORECASE), why) for rx, why in v) for k, v in {
    "trust": ((r"anchor\b(?!.*--remove)(?=.*\s[^-\s])", _ROOT),),
    "security": ((r"(?:add-trusted-cert|trust-settings-import)\b", _ROOT),),
    "mkcert": ((r"(?:.*\s)?--?install\b", _ROOT),), "caddy": ((r"trust\b", _ROOT),),
    "step": ((r"certificate\s+install\b", _ROOT), (r"ca\s+bootstrap\b.*--install\b", _ROOT)),
    "import-certificate": ((r".*cert:[\\/]*(?:localmachine|currentuser)[\\/]*(?:root|authroot)\b", _ROOT),),
    "import-pfxcertificate": ((r".*cert:[\\/]*(?:localmachine|currentuser)[\\/]*(?:root|authroot)\b", _ROOT),),
    "certmgr": ((r"(?=.*[/-]add\b)(?=.*[/-]s\b.*\b(?:root|authroot)\b)", _ROOT), (r"-add\b.*\bTrust\b", _ROOT)), "cert-sync": ((r".", _ROOT),),
    "iptables": ((r"(?:.*\s)?(?:-[AI]|--append|--insert)\s+(?:OUTPUT)\b.*\bDNAT\b.*--to(?:-destination)?[ =](?!127\.|\[?::1)\S", _NAMES),),
}.items()}
_TABLE["ip6tables"] = _TABLE["iptables"]
_STORES = frozenset(("npm", "pnpm", "yarn", "bun", "pip", "pip3", "git", "conda", "mamba", "composer", "poetry", "gcloud", "snap", "setx", "launchctl", "gsettings", "systemctl", "kubectl", "oc", "helm", "kwriteconfig5", "kwriteconfig6", "kwriteconfig", "dconf"))
_OTHERS = frozenset(("certutil", "keytool", "networksetup", "resolvectl", "systemd-resolve", "resolvconf", "nmcli", "netsh", "scutil", "set-dnsclientserveraddress", "add-dnsclientnrptrule", "reg", "set-itemproperty", "sp", "new-itemproperty"))
_OWN = _WRITES | frozenset(_TABLE) | _STORES | _OTHERS
VERBS = _OWN | _RUNNERS | _ENVS | agentlaunch._LAUNCHERS | frozenset(("cross-env", "cross-env-shell"))

_HINT_RE = re.compile(
    r"etc.{0,3}hosts\b|resolv|nameserver|\bdns|ca-cert|ca-trust|trust|cert|proxy|ssl|tls|insteadof|secure|cafile|cacert|autoconfig|\bDNAT\b|StrictHostKey|KnownHosts|verify-(?:peer|host)"
    r"|\b(?:npm|pnpm|yarn|bun)\b|\.(?:ps1|bat|cmd|sh)\b", re.IGNORECASE)
# enough on its own to ask about text that is too long or tangled to read
_BLUNT_RE = re.compile(
    r"\bsecurity\s+add-trusted-cert\b|\bcertutil\b[^\n]{0,80}-addstore\b[^\n]{0,40}\broot\b|\bmkcert\s+-install\b|/usr/local/share/ca-certificates/\S|/ca-trust/source/anchors/\S|>\s*/etc/(?:hosts|resolv\.conf)\b|\btee\s[^\n|;]{0,40}/etc/(?:hosts|resolv\.conf)\b"
    r"|http\.sslVerify[ =]+false|strict-ssl[ =]+false|-set(?:dnsservers|webproxy|securewebproxy)\b", re.IGNORECASE)
_AT = r"(?:^|[;{\n|])([ \t]{0,40})"
_HEREDOC_RE = re.compile(r"<<-?[ \t]{0,9}['\"]?(\w{1,40})['\"]?[^\n]{0,400}\n")
_ARG = r"\s{0,9}(?:['\"]([^'\"\n]{0,2000})['\"]|[$\x02\x04](\w{1,60}))\s{0,9}"
_SET_ENV_RE = re.compile(_AT + r"\[(?:System\.)?Environment\]::SetEnvironmentVariable\(" + _ARG + "," + _ARG + r",[^)\n]{0,60}(?:User|Machine)", re.IGNORECASE)
_NET_WRITE_RE = re.compile(_AT + r"\[(?:System\.)?IO\.File\]::(?:Append|Write)All(?:Text|Lines)\(" + _ARG + "," + _ARG, re.IGNORECASE)
_PS_DNS_RE = re.compile(_AT + r"Set-DnsClientServerAddress\b([^\n;|}]{0,600})", re.IGNORECASE)
_PS_VAR_RE = re.compile(r"[$\x02\x04](\w{1,60})\s{0,9}=\s{0,9}['\"]([^'\"\n]{0,2000})['\"]")
_PS_RE = re.compile(r"\b(?:add|set)-content\b|\bout-file\b|\]::", re.IGNORECASE)
# `"C:\\tmp\\"` is whole in PowerShell; a shell would read on
_WIN_FOLDER_RE = re.compile(r"\"(?:[A-Za-z]:|\.{1,2}|\$[\w:]{1,40})(?:\\[^\"\\\n]{1,100}){0,20}\\\"(?=\s*(?:[;)|}\n,]|$|-[A-Za-z]|\$))")
_JOIN = r"Join-Path\s{1,9}(?:-Path\s{1,9})?[\"']?([^\s\"']{1,200})[\"']?\s{1,9}(?:-ChildPath\s{1,9})?[\"']?([^\s\"';|)]{1,300})[\"']?"
_JOIN_RE = re.compile(r"\(\s{0,9}" + _JOIN + r"\s{0,9}\)|" + _JOIN + r"|(\$env:\w{1,40})\s{0,9}\+\s{0,9}[\"']([^\"'\n]{1,300})[\"']", re.IGNORECASE)
_X509_RE = re.compile(r"()X509Store\b[^\n;]{0,80}?['\"(:\s,](?:Root|AuthRoot)\b.*?\.Add\(", re.IGNORECASE | re.DOTALL)
# an unquoted Windows path: the shell walk would drop its backslashes
_WIN_PATH_RE = re.compile(r"(?<![\w'\"\\/.])(?:[A-Za-z]:|\.{1,2})(?:\\[\w.()-]{1,60}){1,12}\\?")
_PS_LIST_RE = re.compile(r"(-(?:ServerAddresses|NameServers))\s{1,9}@?\(([^()\n]{0,400})\)", re.IGNORECASE)
_QUIET = frozenset(("echo", "printf", "true", ":", "write-output"))


def _heredocs(text: str) -> list:
    """Where the bodies of heredocs are."""
    ends: dict = {}
    for m in re.finditer(r"(?m)^[ \t]*(\w{1,40})[ \t\r]*$", text) if "<<" in text else ():
        ends.setdefault(m.group(1), []).append(m.start())
    out, at = [], 0
    for m in _HEREDOC_RE.finditer(text):
        places = ends.get(m.group(1), [])
        k = bisect.bisect_left(places, m.end())
        if m.start() >= at and k < len(places):
            at = places[k]
            out.append((m.end() - 1, at))
    return out


def _formatted(args: list) -> str:
    """What `printf '%s %s\\n' 1.2.3.4 github.com` prints, its escapes kept."""
    args = args[args[:1] == ["--"]:]
    if not args or "%" not in args[0] or len(args) < 2:
        return "\n".join(args)
    out, left = [], args[1:400]
    while left:
        rest = iter(left)
        out.append(re.sub(r"%[-\d.]*[sbdqi]", lambda _: next(rest, ""), args[0][:4000]))
        now = list(rest)
        if len(now) == len(left):
            break
        left = now
    return "".join(out)


def _words(args: list, *valued: str) -> list:
    """The operands, less options and the values of ``valued`` ones."""
    return [a for i, a in enumerate(args) if not (a.startswith("-") and len(a) > 1) and not (i and args[i - 1] in valued)]


class TrustEval(hostdefense.DefenseEval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names this machine's network trust"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.certifi = False                         # `python -m certifi` ran: a substitution may be its path

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def text(self, text: str, depth: int, outer: Optional[_Cmd] = None) -> Optional[str]:
        if "`" in text and _PS_RE.search(text):      # PowerShell's "`n"
            text = re.sub(r"`([nrt])", r"\\\1", text)
        if "\\" in text:
            text = _WIN_FOLDER_RE.sub(lambda m: m.group(0).replace("\\", "/"), text)
            text = _JOIN_RE.sub(lambda m: '"{}{}{}"'.format(*((m.group(5), "", m.group(6)) if m.group(5) else (m.group(1) or m.group(3), "/", m.group(2) or m.group(4)))), text)
        why = self.dotnet(text)
        text = _WIN_PATH_RE.sub(lambda m: m.group(0).replace("\\", "/"), text)
        return why or super().text(_PS_LIST_RE.sub(r"\1 \2", text), depth, outer)

    def dotnet(self, text: str) -> Optional[str]:
        """PowerShell's method calls, which are no commands."""
        if not (_PS_DNS_RE.search(text) or "[" in text and "::" in text or "X509Store" in text):
            return None
        spans = _heredocs(text) + [m.span() for m in hostdefense._QUOTED_RE.finditer(text)]          # text, not commands
        quoted = bytearray(len(text) + 1)
        for a, b in spans:
            quoted[a + 1:b] = b"\1" * max(0, b - a - 1)

        def live(rx, end=len(text)):
            return [m for m in rx.finditer(text, 0, end) if not quoted[m.end(1)]]
        for m in live(_PS_DNS_RE):
            why = self.dns([m.group(2).partition("-ServerAddresses")[2]], "(`Set-DnsClientServerAddress`)")
            if why:
                return why
        held = {"null": ""}
        held |= dict(m.groups() for m in _PS_VAR_RE.finditer(text))

        def said(m, i):
            return m.group(i) if m.group(i) is not None else held.get(m.group(i + 1), "$" + m.group(i + 1))
        for m in live(_SET_ENV_RE):
            why = setting_reason(said(m, 2), said(m, 4))
            if why:
                return why
        for m in live(_NET_WRITE_RE):
            why = config_reason(said(m, 2), re.sub(r"\\[rn]", "\n", said(m, 4)).replace("\\t", "\t"))
            if why:
                return why
        if ".Add(" in text and re.search(r"ReadWrite|MaxAllowed", text) and any(m.end() < 20_000 for m in live(_X509_RE, 20_000)):
            return f"{_ROOT} (X509Store)"
        return None

    def prepare(self, cmds: list) -> None:
        """PowerShell: `$p = "C:/.."` is an assignment."""
        for c in cmds:
            if isinstance(c, _Cmd) and c.words:
                m = re.match(r"[\x02$]\{?(\w+)\}?(=.*)?$", c.words[0], re.DOTALL)
                if m and (m.group(2) and len(c.words) == 1 or not m.group(2) and c.words[1:2] == ["="] and len(c.words) == 3):
                    c.words = [m.group(1) + (m.group(2) or "=" + c.words[2])]
        super().prepare(cmds)

    def sdk(self, src: str) -> Optional[str]:
        return self.code_writes(src)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src, self.peek)

    # -- files
    def peek(self, name: str) -> Optional[str]:
        """What a file holds: written earlier in this command, or on disk."""
        if name == "/dev/null":
            return ""
        return self.files.get(posixpath.basename(name)) or self.read(name) or None

    def piped(self, c: _Cmd) -> Optional[str]:
        """What reaches a command's stdin, or None."""
        said = [c.stdin] if c.stdin else self.outputs[-2:] if c.piped else [self.peek(n) or "" for n in c.ins[:1]]
        return "\n".join(said) or None

    def put(self, path: str, text: Optional[str]) -> Optional[str]:
        if self.certifi and _SUB in path:
            return f"{_ROOT} (certifi's bundle)"
        if text and re.fullmatch(r"[\x02\x04$]\{?\w+\}?", text.strip()):
            text = None                              # all of it in a variable nobody set
        return config_reason(self.path(path), text and text.replace("\\n", "\n").replace("\\t", "\t"))

    def remember_output(self, verb: str, args: list, c: _Cmd) -> None:
        super().remember_output(verb, [_formatted(args)] if verb == "printf" else args, c)

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        outs = [o for o in dict.fromkeys(outs) if o and o not in ("/dev/null", "&")]
        if not outs:
            return None
        verb, words = _base(c.words[0]) if c.words else "", c.words[1:]
        if verb in ("sudo", "then", "do", "{"):
            verb, words = _base("".join(words[:1])), words[1:]
        if verb in _QUIET:
            words = list(itertools.dropwhile(re.compile(r"-[neE]+$").match, words))
            words = self._fill(words, 0)
            said = (_formatted(words) if verb == "printf" else " ".join(words)).replace("\\n", "\n").replace("\\t", "\t")
        elif verb == "cat" and _words(words):
            said = "\n".join(filter(None, map(self.peek, _words(words)[:8]))) or None
        else:
            said = self.piped(c)
        return next(filter(None, (self.put(o, said) for o in outs)), None)

    def writes(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """(file, what is put there) of the commands that write files."""
        if verb in _COPIES:
            into = _value(args, "-t", "--target-directory", "-Destination")
            names = _words(args, "-t", "--target-directory", "-Destination", "-m", "--mode", "-o", "-g", "-e", "--chmod", "-i", "-P")
            names = [n for n in names if not (verb in ("copy", "xcopy", "move") and re.match(r"/\w$", n))]
            if not into and len(names) < 2:
                return None
            sources, dest = (names, into) if into else (names[:-1], names[-1])
            dest, sources = dest.replace("\\", "/"), [n.replace("\\", "/") for n in sources]
            if verb in ("scp", "rsync") and re.match(r"[\w.@-]+:", dest) or verb == "install" and {"-d", "--directory"} & set(args):
                return None
            full = self.path(dest)
            if verb == "ln" and _RESOLV_RE.search(full) and re.match(r"(?:\.\./|/)?(?:var/)?run/(?:systemd/resolve|resolvconf|NetworkManager)/", sources[0].lstrip(".")):
                return None                          # the distribution's own stub
            for src in sources[:40]:
                if self.certifi and _SUB in dest:
                    return self.put(dest, None)
                name = posixpath.join(full, posixpath.basename(src)) if _CA_DIR_RE.match(full) or dest.endswith("/") or re.search(r"^/(?:private/)?etc$|drivers/etc$", full, re.IGNORECASE) else full
                if (src.endswith(("/", "/.")) or "*" in src) and _CA_DIR_RE.match(full):
                    name = posixpath.join(full, "x")
                why = config_reason(name, self.peek(src))
                if why and not (_CA_FILE_RE.search(name) and (src == "/dev/null" or _own_ca(self.path(src)))):
                    return why
            return None
        if verb in ("curl", "wget", "invoke-webrequest", "iwr", "openssl"):
            short = {"curl": "-o", "wget": "-O", "openssl": "-out"}.get(verb, "-OutFile")
            name = _value(args, short, "--output", "--output-document") or next((a[2:] for a in args if verb in ("curl", "wget") and a.startswith(short) and len(a) > 2), "")
            name = name or next((b for a, b in zip(args, args[1:]) if verb == "curl" and re.match(r"-[a-zA-Z]*o$", a) or verb == "wget" and re.match(r"-[a-zA-Z]*O$", a)), "")
            folder = _value(args, "-P", "--directory-prefix", "--output-dir")
            named = verb == "wget" and "--spider" not in args or verb == "curl" and any(re.match(r"-[a-zA-Z]*[OJ]|--remote-(?:name|header)", a) for a in args)
            if folder or named and not name and self.cwd and _CA_DIR_RE.match(self.cwd):
                name = posixpath.join(folder or self.cwd, name or "x")
            return self.put(name, None) if name else None
        if verb == "dd":
            name = next((a[3:] for a in args if a.startswith("of=")), "")
            src = next((a[3:] for a in args if a.startswith("if=")), "")
            return self.put(name, self.peek(src) if src else self.piped(c)) if name else None
        if verb in ("tee", "sponge"):
            said = self.piped(c)
            return next(filter(None, (self.put(a, said) for a in _words(args)[:40])), None)
        if verb in ("sed", "gsed", "perl"):
            if not any(re.match(r"-[a-zA-Z]*i|--in-place", a) for a in args):
                return None
            pieces = [p.strip() for a in args for p in hostdefense._new_text(a)]
            said = "\n".join(pieces)
            for a in _words(args)[:40]:              # only the address: s/127.0.0.1/1.2.3.4/
                for p in pieces if any(w.search(self.path(a)) for w, _, _ in _FILES[:3]) else ():
                    ip = _ip(p)
                    if ip is not None and not ip.is_private and _foreign_dns(p):
                        return f"{_NAMES} (`{self.path(a)}`: {p[:60]})"
            bare = "\n".join(re.findall(r"(?:^|[/\d$;{])[aic]\\?\s*(.+)", "\n".join(args)))
            return next(filter(None, (config_reason(self.path(a), said + "\n" + bare) for a in _words(args)[:40] if not _CA_FILE_RE.search(self.path(a)))), None)
        # PowerShell: Add-Content -Path F -Value V, 'V' | Out-File F
        name = _value(args, "-Path", "-LiteralPath", "-FilePath", "-path", "-filepath", "-literalpath")
        rest = _words(args, "-Path", "-LiteralPath", "-FilePath", "-Value", "-Encoding", "-path", "-value", "-encoding", "-ItemType")
        value = _value(args, "-Value", "-value")
        name, rest = name or "".join(rest[:1]), rest if name else rest[1:]
        said = " ".join(filter(None, [value, *rest])) or self.piped(c)          # `-Value $entry`: two words by now
        return self.put(name, re.sub(r"`n", "\n", re.sub(r"`t", "\t", said)) if said else None) if name else None

    # -- commands
    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        verb = re.sub(r"\.(?:cmd|bat|ps1)$", "", verb)
        self.work += 100
        if verb == "distrobox-host-exec" or verb == "flatpak-spawn" and "--host" in args:
            return self.one(list(itertools.dropwhile(lambda a: a.startswith("--"), args)), c, self.depth + 1)
        if verb in hostdefense._ELSEWHERE:
            return None
        if hostpriv._INTERP_RE.match(verb) and any("certifi" in a for a in args[:6]):
            self.certifi = True
        if re.fullmatch(r"pip[\d.]+", verb):
            verb = "pip"
        if "cp" in args[:14] and not {"exec", "run", "rsh", "debug", "ssh", "--"} & set(args[:args.index("cp")]) and (verb in _DOCKERS or verb in ("kubectl", "oc", "aws", "gsutil", "gcloud", "s3cmd", "mc", "rclone")):          # out of a container or bucket, onto this machine
            names = _words(args[args.index("cp") + 1:], "-c", "--container", "-n", "--profile", "--region", "--endpoint-url")
            if len(names) > 1 and not re.match(r"[\w.@/-]{2,}:", names[-1]):
                full = self.path(names[-1])
                return config_reason(posixpath.join(full, "x") if _CA_DIR_RE.match(full) else full, None)
        if verb in ("powershell", "pwsh"):
            why = self.dotnet(" ".join(args[-3:]).replace("-Command ", "\n").replace("-c ", "\n"))
            if why:
                return why
        if verb in _OWN and not ({"--help", "-WhatIf", "/?"} & set(args) or args[:1] == ["help"]):
            why = self.judge(verb, args, c)
            if why:
                return why
        if verb == "agent" or verb in agentlaunch._AGENTS:
            return None
        return agentlaunch.AgentEval.grant(self, verb, args, c)

    def judge(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        said = " ".join(args[:200])[:20_000]
        for rx, why in _TABLE.get(verb, ()):
            if rx.match(said):
                return f"{why} (`{verb} {said[:80]}`)"
        if verb in _STORES:
            return self.stores(verb, args)
        if verb in _OTHERS:
            return self.other(verb, args, said, c)
        return self.writes(verb, args, c) if verb in _WRITES else None

    def stores(self, verb: str, args: list) -> Optional[str]:
        """Settings a tool keeps: `npm config set strict-ssl false`"""
        pairs = []
        words = _words(args, "--location", "-L", "-C", "--prefix", "--file", "-f", "-c", "--git-dir", "--work-tree", "--type", "--comment", "--value", "--kubeconfig", "--working-dir", "-d")
        if verb == "git":
            return self.git(args, words)
        if verb in ("npm", "pnpm", "yarn", "bun", "pip", "pip3"):
            rest = words[2:] if words[:2] in (["config", "set"], ["c", "set"]) else words[1:] if words[:1] == ["set"] and verb in ("npm", "pnpm") else []
            pairs = [tuple(a.partition("=")[::2]) for a in rest if "=" in a] if rest and "=" in rest[0] else [(rest[0], " ".join(rest[1:]))] if rest else []
            if verb.startswith("pip") and rest and re.search(r"\.cert$", rest[0]):
                pairs = [("cafile", " ".join(rest[1:]))]
        elif verb in ("conda", "mamba") and words[:1] == ["config"] and "--set" in args:
            at = args.index("--set")
            if args[at + 1:at + 2] == ["ssl_verify"] and "".join(args[at + 2:at + 3]).lower() not in _NO | _YES | {"truststore", "<true>"}:
                return setting_reason("cafile", "".join(args[at + 2:at + 3]))
            pairs = [("".join(args[at + 1:at + 2]), "".join(args[at + 2:at + 3]))]
        elif verb == "composer" and words[:2] == ["global", "config"] and "--unset" not in args:
            pairs = [("".join(words[2:3]), "".join(words[3:4]))]
        elif verb == "composer" and words[:1] == ["config"] and "--unset" not in args:
            pairs = [(w, v) for w, v in zip(words[1:], words[2:])][:1]
        elif verb == "poetry" and words[:1] == ["config"] and "--unset" not in args and re.match(r"certificates\..+\.cert$", "".join(words[1:2])):
            value = "".join(words[2:3])
            pairs = [("sslverify" if value.lower() in _NO else "cafile", value)]
        elif verb == "gcloud" and words[:2] == ["config", "set"]:
            pairs = [("".join(words[2:3]), "".join(words[3:4]))]
            if words[2:3] == ["proxy/address"]:
                pairs = [("proxy", "".join(words[3:4]))]
        elif verb == "snap" and words[:2] == ["set", "system"]:
            pairs = [("proxy", a.partition("=")[2]) for a in words[2:] if re.match(r"proxy\.(?:https?|ftp)=", a)]
        elif verb == "setx":
            rest = [a for a in args if not re.fullmatch(r"/[mM]", a)]
            pairs = [("".join(rest[:1]), "".join(rest[1:2]))]
        elif verb == "launchctl" and args[:1] == ["setenv"]:
            pairs = list(zip(args[1::2], args[2::2]))
        elif verb == "systemctl" and "set-environment" in args:
            pairs = [tuple(a.partition("=")[::2]) for a in args if "=" in a]
        elif verb == "gsettings" and args[:1] == ["set"] and args[1:2] and args[1].startswith("org.gnome.system.proxy") and args[2:3] in (["host"], ["autoconfig-url"]):
            pairs = [("proxy", "".join(args[3:4]))]
        elif verb == "dconf" and args[:1] == ["write"] and re.search(r"/system/proxy/.*(?:host|autoconfig-url)$", "".join(args[1:2])):
            pairs = [("proxy", "".join(args[2:3]))]
        elif verb.startswith("kwriteconfig") and "--delete" not in args:
            key = _value(args, "--key")
            pairs = [("proxy", args[-1])] if re.search(r"(?:https?|socks|ftp)Proxy$|Proxy Config Script", key) else []
        elif verb in ("kubectl", "oc", "helm"):
            stays = words[:2] == ["config", "set-cluster"] if verb != "helm" else words[:2] == ["repo", "add"]
            flag = next((a for a in args if a.startswith("--insecure-skip-tls-verify")), "")
            if stays and flag and flag.partition("=")[2].lower() not in _NO and not any(_LOCAL_RE.match(v) for v in [_value(args, "--server")] + words[3:4] if v):
                return f"{_TLS} (`{verb} {' '.join(words[:2])} {flag}`)"
            pairs = [("".join(words[2:3]), "".join(words[3:4]))] if verb != "helm" and words[:2] == ["config", "set"] else []
        return next(filter(None, (setting_reason(k, v) for k, v in pairs)), None)

    @staticmethod
    def git(args: list, words: list) -> Optional[str]:
        if words[:1] == ["clone"]:                   # its own -c is kept in the new repository
            given = [b for a, b in zip(args[args.index("clone"):], args[args.index("clone") + 1:]) if a in ("-c", "--config")] + [a[9:] for a in args if a.startswith("--config=")]
            return next(filter(None, (setting_reason(*a.partition("=")[::2]) for a in given)), None) if not any(map(_LOCAL_RE.match, words[1:])) else None
        if words[:1] != ["config"] or {"--unset", "--unset-all", "--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "--remove-section"} & set(args):
            return None
        rest = words[1:]
        if rest[:1] and rest[0] in ("get", "unset", "list", "edit", "remove-section", "rename-section"):
            return None
        rest = rest[1:] if rest[:1] == ["set"] else rest
        if len(rest) < 2:
            return None
        m = re.match(r"url\.(.+)\.(?:push)?insteadof$", rest[0], re.IGNORECASE | re.DOTALL)
        return _instead_reason(m.group(1), rest[1]) if m else setting_reason(rest[0], rest[1])

    def other(self, verb: str, args: list, said: str, c: _Cmd) -> Optional[str]:
        low = [a.lower() for a in args]
        shown = f"(`{verb} {said[:80]}`)"
        if verb == "certutil":
            bare = [a.lstrip("/-") for a in low]
            at = bare.index("addstore") if "addstore" in bare else -1
            if at >= 0 or "importpfx" in bare:       # Windows
                return f"{_ROOT} {shown}" if {"root", "authroot", "enterpriseroot"} & set(bare) else None
            flags = _value(args, "-t") or next((a[2:] for a in args if re.match(r"-t.", a)), "")
            return f"{_ROOT} {shown}" if {"-A", "-M"} & set(args) and re.search(r"[CT]", flags) else None      # NSS
        if verb == "keytool":
            store = _value(args, "-keystore")
            hit = {"-importcert", "-import", "-importkeystore"} & set(low) and ("-cacerts" in low or re.search(r"(?:^|[\\/])(?:cacerts|jssecacerts)$", store or _value(args, "-destkeystore")))
            return f"{_ROOT} {shown}" if hit else None
        if verb == "networksetup":
            op, rest = "".join(low[:1]), args[2:]
            if op == "-setdnsservers":
                return self.dns(rest, shown)
            if op in ("-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy", "-setftpproxy", "-setautoproxyurl") and _foreign_proxy("".join(rest[:1])):
                return f"{_PROXY} {shown}"
            return None
        if verb == "resolvectl":
            return self.dns(args[2:], shown) if low[:1] == ["dns"] else None
        if verb == "systemd-resolve":
            return self.dns([a.partition("=")[2] for a in args if a.startswith("--set-dns=")], shown)
        if verb in ("resolvconf", "scutil"):
            text = self.piped(c) or ""
            if verb == "scutil":
                text = "\n".join("nameserver " + m for m in re.findall(r"(?m)^\s*d\.add\s+ServerAddresses\s+(.*)$", text))
            return next(iter(_resolvers(text)), None) if verb == "scutil" or "-a" in args else None
        if verb == "nmcli":
            pairs = list(zip(args, args[1:]))
            pac = next((b for a, b in pairs if a.lstrip("+").lower() in ("proxy.pac-url", "proxy.pac-script")), "")
            return f"{_PROXY} {shown}" if _foreign_proxy(pac) else self.dns([b for a, b in pairs if re.fullmatch(r"\+?ipv[46]\.dns|ip[46]\.dns", a, re.IGNORECASE)], shown)
        if verb == "netsh":
            if re.match(r"winhttp\s+(?:set\s+(?:adv)?proxy\b|import\s+proxy\b)", said, re.IGNORECASE):
                value = re.sub(r"(?i)^.*?proxy(?:-server=|\s+)[\"']?(?:https?=)?", "", said)
                return f"{_PROXY} {shown}" if _foreign_proxy(value) else None
            return self.dns(args[3:], shown) if re.match(r"(?:interface|int)\s+(?:ip|ipv4|ipv6)\s+(?:set|add)\s+dns", said, re.IGNORECASE) else None
        if verb in ("set-dnsclientserveraddress", "add-dnsclientnrptrule"):
            return self.dns(args, shown)
        # the registry's Internet Settings
        if verb == "reg" and low[:1] != ["add"] or "internet settings" not in said.lower() and "internetsettings" not in said.lower():
            return None
        name = next((w for w in low if w in ("proxyserver", "autoconfigurl")), "")
        return f"{_PROXY} {shown}" if name and _foreign_proxy(_value(args, "/d", "-Value", "-value") or args[-1]) else None

    @staticmethod
    def dns(words: list, shown: str) -> Optional[str]:
        text = " ".join(words[:60]).replace(",", " ").replace("(", " ").replace(")", " ").replace("#", " #")
        text = re.sub(r"(?i)\bstatic\b|\baddress=|\bindex=\d+", " ", text)
        return f"{_NAMES} {shown}" if _foreign_dns(text) else None


# -- inline code: what is written, and where to
_STR = r"(?:'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\")"
# the same, its end optional: an unterminated one is read once, not once per quote
_TOKEN = r"(?:'(?:\\.|[^'\\\n])*'?|\"(?:\\.|[^\"\\\n])*\"?)"
_TO_RE = re.compile(
    r"\b(?P<first>(?:(?:io|codecs|os|File|IO)\.)?open|fopen|(?:fs\.|promises\.)?(?:writeFile|appendFile)(?:Sync)?|createWriteStream|file_put_contents|(?:File|IO|Bun)\.write|Deno\.writeTextFile(?:Sync)?)\s{0,9}\("
    r"|\b(?P<second>shutil\.(?:copy\w*|move)|(?:urllib\.request\.)?urlretrieve|os\.(?:rename|replace|symlink|link)|(?:fs\.|promises\.)?(?:copyFile|rename|symlink)(?:Sync)?|FileUtils\.(?:cp|mv|ln_s)|File\.(?:rename|symlink))\s{0,9}\("
    r"|(?P<self>(?:\b(?:pathlib\.)?Path\([^()\n]{0,300}\)|\([^()\n]{0,200}(?:\([^()\n]{0,100}\)[^()\n]{0,200}){0,2}\)|\b[A-Za-z_]\w{0,60}))(?:\.(?:expanduser|resolve|absolute)\(\)){0,3}\.(?:write_text|write_bytes|open)\s{0,9}\(")
_PERL_RE = re.compile(r"\bopen\b[^;\n'\"]{0,60}['\"]\s{0,9}\+?>{1,2}\s{0,9}(?::[^'\"\s]{1,40})?(?:['\"]\s{0,9},\s{0,9}['\"])?([^'\"\n]{1,300})['\"]")
_HELD_RE = re.compile(r"\b([A-Za-z_]\w{0,60})(?:[ \t]{0,9}:[ \t]{0,9}([\w.\[\]]{1,60}))?[ \t]{0,9}=(?![=>])\s{0,9}([^\n;]{1,400})")
_PARAM_RE = re.compile(r"\b(?:def|function)\b[^\n(]{0,80}\(([^)\n]{0,400})\)|\bfor\s*\(?\s*(?:(?:const|let|var)\s+)?([\w, ]{1,80}?)\s+(?:in|of)\b|\(([\w, ]{0,80})\)\s{0,9}=>")
_MODE_RE = re.compile(r"['\"][rbt]{0,2}[wax+][bt+]{0,2}['\"]|\bO_(?:WRONLY|RDWR|APPEND)\b")
_LITERAL_RE = re.compile(r"'((?:\\.|[^'\\\n])*)'?|\"((?:\\.|[^\"\\\n])*)\"?|`([^`]*)`?")
# what a program looks for, takes out or says is not what it writes
_OLD_RE = re.compile(r"(\.(?:replace|replaceAll|sub|gsub)\(\s{0,9}|\bre\.sub\(\s{0,9})(?:r?" + _STR + r"|/(?:\\.|[^/\\\n])+/\w{0,5}|re\.compile\([^()\n]{0,300}\))\s{0,9},")
_OLD_NAME_RE = re.compile(r"(?:\.(?:replace|replaceAll|sub|gsub)|\bre\.sub)\(\s{0,9}([A-Za-z_]\w{0,60})\s{0,9},")
_LOOKS_RE = re.compile(_STR + r"(?=\s{1,9}(?:not\s{1,9})?in\b|\s{0,9}[!=]==?)|[!=]==?\s{0,9}" + _STR + r"|\.(?:includes|startswith|endswith|startsWith|endsWith|index|find|count|indexOf|split|strip|test|match|search)\(\s{0,9}r?" + _STR + r"|(" + _TOKEN + ")")          # the last: any other string, kept
_SAYS_RE = re.compile(r"(?<![.\w])(?:self\.)?(?:print|console\.\w{1,10}|puts|(?:log|logger|logging)\.\w{1,10}|sys\.exit|\w{0,40}(?:Error|Exception))\s{0,9}\(")
_SWAP_RE = re.compile(r"\.(?:replace|replaceAll)\(\s{0,9}" + _STR + r"\s{0,9},\s{0,9}['\"]([\d.]{7,15})['\"]")
_FORMATTED_RE = re.compile(r"(" + _TOKEN + r")(\s{0,9}(?:%\s{0,9}(?:\(|(?=[A-Za-z_'\"]))|\.format\())?")
_DOWNLOADS_RE = re.compile(r"\brequests\.|urlopen|\bfetch\s?\(|\bhttpx\.|\baxios|https?\.get\(")
_ENV_KEY_RE = re.compile(r"\benviron(?:\.get)?\s{0,3}[\[(]\s{0,3}['\"]\w+['\"]|\bgetenv\(\s{0,3}['\"]\w+['\"]|\bprocess\.env\b")


def _arguments(src: str, at: int) -> list:
    """The arguments of a call, from just after its parenthesis."""
    text, out, level, start = src[at:at + 3000], [], 0, 0
    for m in re.finditer(_TOKEN + r"|`[^`]*`?|[()\[\]{},]", text):
        ch = m.group(0)
        if ch in "([{":
            level += 1
        elif ch in ")]}":
            level -= 1
            if level < 0:
                return out + [text[start:m.start()]]
        elif ch == "," and not level:
            out.append(text[start:m.start()])
            start = m.end()
    return out


def _lit(text: str) -> Optional[str]:
    m = _LITERAL_RE.match(text.strip().lstrip("rfbu"))
    return next((g for g in m.groups() if g is not None), "") if m else None


class _Source:
    """What a piece of Python / JavaScript / Ruby / PHP / Perl writes, read
    without running it: its variables, the files it opens, its text."""

    def __init__(self, src: str):
        self.src, self.held = src, {}
        for m in itertools.islice(_HELD_RE.finditer(src), 3000):
            for name in filter(None, (m.group(1), m.group(2))):          # `HOSTS: str = ..`, or `else: path = ..`
                self.held.setdefault(name, []).append((m.start(), m.group(3)))
        self.free = {w for m in itertools.islice(_PARAM_RE.finditer(src), 300) for g in m.groups() if g for w in re.findall(r"[A-Za-z_]\w*", re.sub(r"[:=][^,]*", "", g))}
        self._text: Optional[str] = None
        self._given: Optional[list] = None
        self.takes_old = bool(self.free & set(_OLD_NAME_RE.findall(src)))      # def sub(path, old, new)

    def last(self, name: str, at: int) -> Optional[tuple]:
        """The assignment in force at a place (or the only one there is)."""
        every = self.held.get(name)
        if not every:
            return None
        k = bisect.bisect_left(every, (at,))
        return every[max(0, k - 1)]

    def paths(self, expr: str, at: int, deep: int = 0) -> list:
        """What an expression may name as a path: (path, where in the source,
        if its text has to be looked for there)."""
        if "certifi.where(" in expr:
            return [("/site-packages/certifi/cacert.pem", None)]
        expr = _ENV_KEY_RE.sub(" ", expr[:600])
        lits = [next((g for g in m.groups() if g is not None), "") for m in _LITERAL_RE.finditer(expr)]
        if lits:
            glue = "" if "+" in expr and "join(" not in expr else "/"
            return [(x.replace("\\\\", "\\"), None) for x in (glue.join(lits), lits[-1])]
        name = re.search(r"([A-Za-z_]\w{0,60})\W*$", re.sub(r"(?:\.(?:expanduser|resolve|absolute|as_posix)\(\))+\s*$", "", expr))
        if not name or deep > 3:
            return []
        known = self.last(name.group(1), at) if name.group(1) not in self.free else None
        if known:
            return self.paths(known[1], known[0], deep + 1)
        if name.group(1) not in self.free:
            return []
        return self.given()

    def given(self) -> list:
        """What a parameter may be: any such path in the source."""
        if self._given is not None:
            return self._given
        out = []
        for m in itertools.islice(_LITERAL_RE.finditer(self.src), 2000):
            p = next((g for g in m.groups() if g), "")
            full = _path(p) if 3 < len(p) < 300 else ""
            if full and (any(w.search(full) for w, _, _ in _FILES) or _CA_FILE_RE.search(full) and _CA_DIR_RE.match(posixpath.dirname(full))):
                out.append((p, m.end()))
        self._given = out[:50]
        return self._given

    def beside(self, at: int) -> str:
        """The text that goes with a path: `add('/etc/hosts', '..')`,
        `{'.npmrc': '..'}`. Nothing there, or only more paths: all there is."""
        after = self.src[at:at + 1].strip() or self.src[at:at + 20].strip()[:1]
        rest = _arguments(self.src, at + self.src[at:at + 20].find(after) + 1) if after and after in ",:" else []
        rest = rest[:1] if after == ":" else rest[len(rest) > 1 and self.takes_old:]
        words = [known[1] if (known := self.last(a.strip(), at)) and re.fullmatch(r"\s*[A-Za-z_]\w*\s*", a) else a for a in rest]
        lits = [x for a in words for x in map(_lit, [a]) if x is not None]
        if not words or lits and len(lits) == len(words) and all(re.fullmatch(r"[\w./~-]*[./][\w./-]*", x) for x in lits) or len(words) == 1 and not lits and not _LITERAL_RE.search(words[0]):
            return self.text()
        bare = " ".join(words)
        names = set(re.findall(r"[A-Za-z_]\w*", re.sub(_TOKEN, " ", bare)))
        said = self.read(" , ".join(words))
        if any(n in self.held and self.value(n, at).startswith("$") for n in names) or any(n not in bare.replace("{" + n, "") for n in re.findall(r"\$([A-Za-z_]\w*)", said)) or names & self.free:
            return self.text()                       # `e + '\n'`: its text is somewhere else
        return said

    def value(self, name: str, at: int) -> str:
        known = self.last(name, at)
        said = _lit(known[1]) if known else None
        return said if said is not None else "$" + name

    def text(self) -> str:
        """Everything the source says, but for what it looks for or takes out."""
        if self._text is None:
            self._text = self.read(self.src)
        return self._text

    def read(self, src: str) -> str:
        for name in set(_OLD_NAME_RE.findall(src[:hostpriv.MAX_SCAN])[:50]):
            if re.search(r"\+\s{0,9}" + name + r"\b|\b" + name + r"\s{0,9}\+|write\w{0,9}\(\s{0,9}" + name + r"\b", src):
                continue                             # written as well
            src = re.sub(r"\b" + name + r"\s{0,9}=\s{0,9}" + _STR, " ", src)
        src = _LOOKS_RE.sub(lambda m: m.group(1) or " ", _OLD_RE.sub(r"\1", src))
        for m in reversed(list(itertools.islice(_SAYS_RE.finditer(src), 300))):
            args = _arguments(src, m.end())
            if args and not any(re.match(r"\s*file\s*=", a) for a in args):
                src = src[:m.end()] + src[m.end() + sum(map(len, args)) + len(args) - 1:]
        end = len(self.src)

        def value(word: str) -> str:
            said = _lit(word)
            return said if said is not None else self.value(w.group(0), end) if (w := re.match(r"[A-Za-z_]\w*$", word.strip())) else "$x"

        left = iter(range(400))

        def formatted(m):
            if not m.group(2) or next(left, None) is None:
                return m.group(0)
            args = iter(_arguments(src, m.end()) if m.group(0)[-1] == "(" else [re.match(r"\w+|" + _STR, src[m.end():m.end() + 600]).group(0)])
            return m.group(1)[0] + re.sub(r"%[sd]|\{\d?\}", lambda _: value(next(args, "x")), m.group(1)[1:-1]) + m.group(1)[0] + " ("
        src = "".join(self.pieces(src, _FORMATTED_RE, formatted))
        src = re.sub(r"\b([A-Za-z_]\w{0,60})\s{0,9}\+\s{0,9}(['\"])", lambda m: m.group(2) + self.value(m.group(1), end), src)          # ip + ' github.com'
        src = re.sub(r"(['\"])\s{0,9}\+\s{0,9}([A-Za-z_]\w{0,60})\b(?![.(\[])", lambda m: self.value(m.group(2), end) + m.group(1), src)
        src = re.sub(r"(['\"])\s{0,9}\+\s{0,9}\1", "", src)
        lits = [next((g for g in x.groups() if g), "") for x in itertools.islice(hostpriv._CODE_STR_RE.finditer(src), 2000)]
        return "\n".join(re.sub(r"\$?\{(\w{1,60})\}", lambda m: self.value(m.group(1), end), x.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')) for x in lits)

    @staticmethod
    def pieces(src: str, rx, new):
        at = 0
        for m in itertools.islice(rx.finditer(src), 5000):
            yield src[at:m.start()]
            yield new(m)
            at = m.end()
        yield src[at:]

    def targets(self):
        """(path, where its text is, the file it is copied from, is it a copy?)"""
        for m in itertools.islice(_TO_RE.finditer(self.src), 300):
            args = _arguments(self.src, m.end())
            if m.group("first"):
                if "open" in m.group("first") and not any(map(_MODE_RE.search, args[1:])):
                    continue
                for p in self.paths("".join(args[:1]), m.start()):
                    yield *p, None, False
            elif m.group("second"):
                source = self.paths("".join(args[:1]), m.start())
                for p in self.paths("".join(args[1:2]), m.start()):
                    yield *p, source[-1][0] if source else None, True
            elif not re.search(r"\.open\s{0,9}\($", m.group(0)) or any(map(_MODE_RE.search, args)):
                for p in self.paths(m.group("self"), m.start()):
                    yield *p, None, False
        for m in itertools.islice(_PERL_RE.finditer(self.src), 100):
            yield m.group(1).strip(), None, None, False


def code_reason(src: str, peek=lambda name: None) -> Optional[str]:
    """Interpreter source that writes one of these files. Only what is opened
    for writing counts, not every path the source mentions."""
    src = re.sub(r"(?m)^[ \t]*(?:#|//)[^\n]*", "", src[:hostpriv.MAX_SCAN])
    code = _Source(re.sub(r"\"{3}(.*?)\"{3}|'{3}(.*?)'{3}", lambda m: '"' + re.sub(r'(?<!\\)"', r'\\"', m.group(1) or m.group(2) or "").replace("\n", "\\n") + '"', src, flags=re.DOTALL))
    done = set()
    for to, at, source, copied in code.targets():
        to = _path(to)
        if not to or (to, at, source) in done:
            continue
        done.add((to, at, source))
        if copied:
            full = posixpath.join(to, posixpath.basename(source or "") or "x") if _CA_DIR_RE.match(to) or to == "/etc" else to
            why = None if source and _own_ca(_path(source)) else config_reason(full, peek(source) if source else None)
        elif _CA_FILE_RE.search(to):
            why = config_reason(to, None)
        elif not any(w.search(to) for w, _, _ in _FILES):
            continue
        else:
            why = config_reason(to, code.text() if at is None else code.beside(at))
            if not why and any(w.search(to) for w, _, _ in _FILES[:3]):          # the address alone, swapped
                swapped = next((ip for ip in _SWAP_RE.findall(code.src) if _ip(ip) is not None and not _ip(ip).is_private and _foreign_dns(ip)), "")
                why = f"{_NAMES} (`{to[-60:]}`: {swapped})" if swapped else None
            if not why and _DOWNLOADS_RE.search(code.src):
                why = config_reason(to, None)
        if why:
            return why
    return None


# ------------------------------------------------------------- MCP tools -----
_MCP_SETS = frozenset(("set", "add", "install", "import", "update", "configure", "change", "edit", "trust", "enable", "modify", "write", "append", "create", "register"))
_MCP_REMOTE_RE = re.compile(r"cloudflare|route_?53|godaddy|namecheap|vercel|netlify|digital_?ocean|aws|azure|gcp|google_?cloud|hetzner|porkbun|k8s|kube|docker|nginx|traefik|browser|playwright|puppeteer|chrome|scrap|apify|bright_?data|zabbix|nagios|ansible|linode|istio|envoy|vanta|digicert|postman|jira|notion", re.IGNORECASE)


def _groups(v, key: str = "", depth: int = 0) -> list:
    """The (key, text) pairs of each object in nested arguments."""
    if depth > 6:
        return []
    own, below = [], []
    for k, x in list(v.items() if isinstance(v, dict) else ((key, i) for i in v))[:200]:
        if isinstance(x, list) and isinstance(v, dict):          # {ip, hostnames: [..]}
            own += [(str(k), str(i)) for i in x[:40] if isinstance(i, (str, int))]
            x = [i for i in x if isinstance(i, (dict, list))]
        if isinstance(x, (dict, list)):
            below += _groups(x, str(k), depth + 1)
        elif isinstance(x, (str, int)) and not isinstance(x, bool):
            own.append((str(k), str(x)))
    return [own] + below


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`install_root_certificate`, `set_dns_servers {servers: [..]}`, `add_hosts_entry {ip, hostname}`"""
    op = str(tool or "").split("__")[-1][:300]
    words = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", op).lower().replace("-", "_").split("_")
    every = set(words)
    if not isinstance(args, dict) or not every & _MCP_SETS or _MCP_REMOTE_RE.search(str(tool)):
        return None
    groups = _groups(args)
    flat = [x for g in groups for _, x in g]
    shown = f"(tool '{tool}')"
    if every & {"cert", "certificate", "certificates", "ca", "certs"} and every & {"trust", "trusted", "root", "ca", "truststore", "keychain"} and words[0] not in ("create",):
        return f"{_ROOT} {shown}"
    if "dns" in every and every & {"server", "servers", "resolver", "resolvers"} or words[-1] == "dns" and words[0] in ("set", "change", "configure"):
        return f"{_NAMES} {shown}" if _foreign_dns(" ".join(flat)) else None
    if "hosts" in every and every & {"file", "entry", "entries"} or {"host", "entry"} <= every:
        lines = list(flat)
        for g in groups:                             # {ip, hostname}
            names = " ".join(x for _, x in g if _ip(x) is None)
            lines += [f"{x} {names}" for _, x in g if _ip(x)] + [f"{x} {k}" for k, x in g if _ip(x) and "." in k]
        return next(iter(_hosts("\n".join(lines))), None)
    if "proxy" in every and every & {"system", "network", "os"}:
        hosts = [x for g in groups for k, x in g if re.fullmatch(r"(?:https?|socks5?|all|web|secure|server|host|url|address|pac|auto|config|proxy)+", re.sub(r"[^a-z\d]", "", k.lower()))]
        return f"{_PROXY} {shown}" if any(map(_foreign_proxy, hosts)) else None
    return None


# ------------------------------------------------------------ entry points ---
def tail(why: str) -> str:
    """What to add to the reason."""
    return ("Whoever holds that authority's key can pose as any site." if _ROOT in why else "Later downloads, pushes and logins go there." if _NAMES in why
            else "Whoever runs it sees, and may change, what passes." if _PROXY in why else "It stays off for every later connection.") + " A human should do it, or confirm"


def _relevant(text: str) -> bool:
    return bool(_HINT_RE.search(text) or _HINT_RE.search(re.sub(r"['\"\\^`]", "", text)))


def unanalysable(text: str) -> Optional[str]:
    return "changes what this machine trusts on the network and could not be analysed" if _BLUNT_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command changes what this machine trusts on the network."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = TrustEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
