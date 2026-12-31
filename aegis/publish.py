"""Detection for ``rules.rule_publish_protect``: does this publish something?

Plan (threat model in the rule's docstring). One question: does this command
put code, an image or text where outsiders will install or read it, under the
user's name?

* package registries: npm, PyPI, crates.io, RubyGems, Maven, NuGet, ...;
* container and chart registries (``docker push``, ``buildx --push``, ``crane``);
* extension and app stores (``vsce publish``, ``eas submit``);
* releases and their files (``gh release create``, ``goreleaser release``);
* gists and public paste / file-drop sites.

The shell walk is ``accessgrant.AccessEval``; only the judgement is here, plus
one more thing that runs: a package.json script (``npm run release``). Dry
runs, local installs and registries on localhost are never judged.
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Optional

from . import accessgrant, hostpriv, infradestroy
from .accessgrant import _flag, _helps, _is
from .hostpriv import _Cmd, _base
from .infradestroy import _DOCKERS, _ENVS, _FETCH, _LOCAL_RE, _RUNNERS, _short, _value

_PKG = "publishes a package that others install"
_IMG = "pushes an image that others run"
_STORE = "submits to an extension or app store"
_REL = "publishes a release that others download"
_TEXT = "posts text to a public or link-shared page"
_DATA = "uploads files to a public hub"

# CLI -> (subcommand words, why). Options may stand anywhere between the words.
_TABLE = {
    "npm": (("dist-tag add", _PKG), ("dist-tags add", _PKG), ("deprecate", _PKG), ("stage publish", _PKG)),
    "pnpm": (("publish", _PKG), ("dist-tag add", _PKG), ("deprecate", _PKG)),
    "yarn": (("publish", _PKG), ("npm publish", _PKG), ("npm tag add", _PKG), ("tag add", _PKG)),
    "bun": (("publish", _PKG),), "deno": (("publish", _PKG),), "jsr": (("publish", _PKG),),
    "lerna": (("publish", _PKG),), "changeset": (("publish", _PKG),), "auto": (("shipit", _REL), ("release", _REL)),
    "release-please": (("github-release", _REL),), "wasm-pack": (("publish", _PKG),),
    "twine": (("upload", _PKG),), "uv": (("publish", _PKG),), "poetry": (("publish", _PKG),), "flit": (("publish", _PKG),),
    "hatch": (("publish", _PKG),), "pdm": (("publish", _PKG),), "rye": (("publish", _PKG),),
    "maturin": (("publish", _PKG), ("upload", _PKG)), "anaconda": (("upload", _PKG),),
    "cargo": (("publish", _PKG), ("workspaces publish", _PKG), ("ws publish", _PKG)),
    "gem": (("push", _PKG), ("release", _PKG)), "lein": (("deploy", _PKG),), "rebar3": (("hex publish", _PKG),),
    "dotnet": (("nuget push", _PKG),), "nuget": (("push", _PKG),), "dart": (("pub publish", _PKG),), "flutter": (("pub publish", _PKG), ("packages pub publish", _PKG)),
    "pod": (("trunk push", _PKG),), "swift": (("package-registry publish", _PKG),), "luarocks": (("upload", _PKG),),
    "cabal": (("upload", _PKG),), "stack": (("upload", _PKG),), "conan": (("upload", _PKG),), "opam": (("publish", _PKG),),
    "ansible-galaxy": (("collection publish", _PKG),), "helm": (("push", _PKG), ("cm-push", _PKG)), "cr": (("upload", _PKG),),
    "vsce": (("publish", _STORE),), "ovsx": (("publish", _STORE),), "web-ext": (("sign", _STORE),), "eas": (("submit", _STORE),),
    "snapcraft": (("upload", _STORE), ("push", _STORE), ("release", _STORE)),
    "fastlane": (("deliver", _STORE), ("supply", _STORE), ("pilot upload", _STORE), ("run upload_to_app_store", _STORE),
                 ("run upload_to_play_store", _STORE), ("run upload_to_testflight", _STORE),
                 ("upload_to_app_store", _STORE), ("upload_to_play_store", _STORE), ("upload_to_testflight", _STORE)),
    "hf": (("upload", _DATA), ("upload-large-folder", _DATA)),
    "glab": (("release create", _REL), ("release upload", _REL), ("snippet create", _TEXT)),
    "crane": (("push", _IMG), ("copy", _IMG), ("cp", _IMG), ("append", _IMG), ("tag", _IMG), ("mutate", _IMG)),
    "oras": (("push", _IMG), ("copy", _IMG), ("cp", _IMG), ("attach", _IMG), ("tag", _IMG)),
    "regctl": (("image copy", _IMG), ("image import", _IMG)),
    "buildah": (("push", _IMG), ("manifest push", _IMG)), "skopeo": (("copy", _IMG), ("sync", _IMG)),
    "ko": (("build", _IMG), ("publish", _IMG), ("apply", _IMG), ("resolve", _IMG)),
}
_TABLE["huggingface-cli"] = _TABLE["hf"]
_TABLE = {k: tuple((s.split(), why) for s, why in v) for k, v in _TABLE.items()}
# publish when run at all
_TOOLS = {"np": _PKG, "semantic-release": _REL, "release-it": _REL, "pastebinit": _TEXT, "wgetpaste": _TEXT, "gist": _TEXT, "cpan-upload": _PKG}
_PS = frozenset(("publish-module", "publish-script", "publish-psresource"))
_MVN, _GRADLE = frozenset(("mvn", "mvnw", "mvnd")), frozenset(("gradle", "gradlew"))
_NC = frozenset(("nc", "ncat", "netcat"))
VERBS = frozenset(_TABLE) | frozenset(_TOOLS) | _PS | _MVN | _GRADLE | _NC | _RUNNERS | _FETCH | _DOCKERS | _ENVS | frozenset((
    "gh", "nx", "goreleaser", "sbt", "mix", "rake", "xcrun", "altool", "cross-env", "cross-env-shell"))
# run the command that follows, after options and a version or environment name
_WITH = frozenset(("corepack", "volta", "fnm", "nvm", "conda", "mamba", "micromamba", "concurrently", "rbenv", "nodenv", "pyenv"))

# `npx @changesets/cli publish`: the package is not named like its command
_PACKAGES = {"@changesets/cli": "changeset", "@vscode/vsce": "vsce", "eas-cli": "eas", "huggingface_hub": "hf", "@intuit-auto/auto": "auto"}
_IMAGES = {"goreleaser": "goreleaser", "twine": "twine", "crane": "crane", "skopeo": "skopeo", "maturin": "maturin", "oras": "oras", "regctl": "regctl", "helm": "helm"}

_NPM_PUBLISH_RE = re.compile(r"pub(?:l(?:i(?:s(?:h)?)?)?)?$")      # npm takes any unambiguous prefix
# `--dry-run` there is an error, an option's value, or ignored
_NO_DRY_RUN = frozenset(("gh", "glab", "twine", "gem", "vsce", "ovsx", "crane", "hf", "huggingface-cli", "lerna", "changeset"))
# what only prints
_SHOWS = {
    "np": re.compile(r"--preview$"), "release-it": re.compile(r"--(?:release-version|changelog)$"), "gist": re.compile(r"-[lr]$|--(?:list|read|login|delete)\b"),
    "pastebinit": re.compile(r"-l$"), "wgetpaste": re.compile(r"-[LSE]$|--list"), "semantic-release": re.compile(r"--print|--noop$"),
    "rake": re.compile(r"-[TDPWnA]|--(?:tasks|describe|prereqs|where|dry-run)\b"), "auto": re.compile(r"-d$"),
    "dart": re.compile(r"-n$"), "flutter": re.compile(r"-n$"),
}
# tool -> (options that name its registry, variables that do)
_JS = (("--registry",), ("npm_config_registry", "NPM_CONFIG_REGISTRY", "YARN_NPM_PUBLISH_REGISTRY", "YARN_NPM_REGISTRY_SERVER"))
_REGISTRY = {
    **dict.fromkeys(("npm", "pnpm", "yarn", "bun", "lerna", "changeset", "np"), _JS),
    "twine": (("--repository-url",), ("TWINE_REPOSITORY_URL",)), "uv": (("--publish-url",), ("UV_PUBLISH_URL",)), "hatch": (("--repo", "-r"), ("HATCH_INDEX_REPO",)),
    "pdm": (("--repository", "-r"), ("PDM_PUBLISH_REPO",)), "maturin": (("--repository-url",), ("MATURIN_REPOSITORY_URL",)), "flit": ((), ("FLIT_INDEX_URL",)),
    "cargo": (("--index",), ()), "gem": (("--host",), ("RUBYGEMS_HOST",)), "ansible-galaxy": (("--server", "-s"), ()),
    "nuget": (("-Source", "-source", "-s", "--source"), ()), "dotnet": (("-s", "--source"), ()),
}
# options whose value is the next word
_PM_VALUED = frozenset((
    "-w", "--workspace", "--prefix", "-C", "--dir", "--cwd", "--filter", "-F", "--filter-prod", "--registry", "--tag", "--otp", "--access", "--loglevel", "--userconfig",
    "--globalconfig", "--cache", "--reporter", "--workspace-concurrency", "--publish-branch", "--script-shell", "--new-version", "--mutex", "--network-timeout", "--cache-folder"))
_DOCKER_VALUED = frozenset((
    "-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory", "--builder",
    "-n", "--namespace", "--address", "--progress", "--ansi", "--parallel", "--tlscacert", "--tlscert", "--tlskey", "--root", "--runroot", "--storage-driver", "--storage-opt",
    "--url", "--identity", "--connection", "--hosts-dir", "--data-root", "--cgroup-manager", "--snapshotter", "--authfile", "--creds", "--cert-dir", "--format", "--platform"))
_IMAGE_VALUED = frozenset((
    "--platform", "-f", "--image-refs", "--artifact-type", "-a", "--annotation", "--annotation-file", "--config", "-u", "-p", "--username", "--password", "--concurrency",
    "--image-spec", "--format", "--authfile", "--creds", "--cert-dir", "--ca-file", "--cert-file", "--key-file", "--keyring", "--signature-policy", "--digestfile", "--sign-by", "--registry-config", "-v", "--verbosity"))
_GRADLE_VALUED = frozenset((
    "-x", "--exclude-task", "-p", "--project-dir", "-b", "--build-file", "-c", "--settings-file", "-I", "--init-script", "-g", "--gradle-user-home", "--task", "--tests",
    "--group", "--configuration", "--dependency", "--console", "--max-workers", "--warning-mode", "--property"))
_MVN_VALUED = frozenset((
    "-pl", "--projects", "-f", "--file", "-P", "--activate-profiles", "-rf", "--resume-from", "-s", "--settings", "-gs", "--global-settings", "-t", "--toolchains", "-T", "--threads",
    "-l", "--log-file", "-D", "--define", "-b", "--builder"))
# a manager's own commands: not a package script, even if one has that name
_PM_OWN = {
    "pnpm": "pack install i add remove rm update up upgrade link unlink outdated list ls why audit exec dlx create init config store import rebuild prune patch deploy"
            " fetch env setup info view publish dist-tag",
    "yarn": "pack install add remove upgrade up link unlink outdated list why audit exec dlx create init config import cache publish npm tag plugin set info dedupe",
    "bun": "install i add remove rm update link unlink outdated why audit x create init patch pm publish info upgrade build test",
}
_PM_OWN = {k: frozenset(v.split()) for k, v in _PM_OWN.items()}
# options a runner reads before the program's name
_LEAD_VALUED = frozenset((
    "--registry", "--loglevel", "--cache", "--userconfig", "--only-group", "--spec", "--index", "--default-index", "--index-url", "--extra-index-url", "--constraints",
    "--constraint", "--keyring-provider", "--index-strategy", "--with-requirements", "--with-editable", "--override", "--resolution", "--config-file", "--pip-args"))
_SPEC_RE = re.compile(r"^([\w.-]{1,100})(?:\[[\w,.-]{0,100}\])?(?:(?:[=<>~!]=|[<>]).*)?$")
_GORELEASER_VALUED = frozenset(("-f", "--config", "-p", "--parallelism", "--timeout", "--release-notes", "--release-header", "--release-footer", "--skip", "--id"))
_GRADLE_TASK_RE = re.compile(
    r"^:?(?:[\w.-]{1,80}:){0,8}(?:publish(?:(?!\w{0,80}(?:Reports?|Results?|Coverage)To[A-Z])\w{0,200}?To(?!\w{0,60}Local(?:Repo(?:sitory)?){0,2}$|BuildDir)[A-Z]\w{0,200}|Plugins?|Mods|\w{0,80}(?:Bundle|Apks?)|(?:Release)?Apps?)?|uploadArchives|closeAndRelease\w{0,80}|jib)$")
_MVN_GOAL_RE = re.compile(r"^(?:deploy|(?:[\w.-]{1,80}:){0,2}(?:(?:maven-)?(?:deploy|gpg|release|nexus-staging|central-publishing)(?:-maven)?(?:-plugin)?(?::[\w.-]{1,40})?"
                          r":(?:deploy|deploy-file|sign-and-deploy-file|perform|release|publish)|jib(?:-maven-plugin)?(?::[\w.-]{1,40})?:build)(?:@[\w-]{1,40})?)$")
_SBT_RE = re.compile(r"(?:[\w-]{1,80}\s{0,4}/\s{0,4}){0,4}(?:publish|publishSigned|sonatypeRelease|sonatypeBundleRelease|sonaRelease|ci-release|release)(?:\s+[^/\s].*)?$", re.DOTALL)
_SBT_PREFIX_RE = re.compile(r"^(?:\+\+\S{1,40}\s+|\+\s*)")

# -- over HTTP: (URL, methods, why)
_WWW = r"^(?:https?://)?(?:[^/@]{0,200}@)?"
_PASTE = (r"(?:(?:www|api)\.)?(?:pastebin\.com|paste\.rs|dpaste\.(?:com|org)|ix\.io|sprunge\.us|termbin\.com|0x0\.st|x0\.at|envs\.sh|clbin\.com|transfer\.sh|file\.io"
          r"|catbox\.moe|litterbox\.catbox\.moe|bashupload\.com|temp\.sh|oshi\.at|tmpfiles\.org|uguu\.se|hastebin\.com|toptal\.com/developers/hastebin|paste\.ee|bpa\.st"
          r"|paste\.debian\.net|paste\.mozilla\.org|paste\.centos\.org|paste\.c-net\.org|(?:\w{1,20}\.)?gofile\.io|rentry\.co|controlc\.com)(?=[:/?]|$)")
_PASTE_RE = re.compile(_WWW + _PASTE, re.IGNORECASE)
_API = tuple((re.compile(p, re.IGNORECASE), frozenset(m.split()), why) for p, m, why in (
    (_WWW + r"registry\.(?:npmjs\.org|yarnpkg\.com)/(?!-/user|-/v1/login)", "PUT", _PKG),
    (_WWW + r"(?:upload|test)\.pypi\.org/legacy", "POST", _PKG), (_WWW + r"crates\.io/api/v1/crates/new", "PUT", _PKG),
    (_WWW + r"rubygems\.org/api/v1/gems/?(?:\?|$)", "POST", _PKG), (_WWW + r"(?:www\.)?nuget\.org/api/v2/package", "PUT POST", _PKG),
    (_WWW + r"(?:npm|maven|nuget|rubygems)\.pkg\.github\.com/", "PUT POST", _PKG), (_WWW + r"central\.sonatype\.com/api/v1/publisher/upload", "POST", _PKG),
    (_WWW + r"uploads\.github\.com/repos/", "POST", _REL), (_WWW + r"[^/]+/v2/.+/manifests/[^/]+$", "PUT", _IMG),
    (_WWW + _PASTE, "POST PUT", _TEXT),
))
# the path of a GitHub / GitLab API call
_REST = tuple((re.compile("^" + p + "$"), frozenset(m.split()), why) for p, m, why in (
    (r"repos/(?:[^/]+/)?[^/]+/releases", "POST", _REL), (r"repos/(?:[^/]+/)?[^/]+/releases/[^/]+", "PATCH", _REL), (r"gists(?:/\w+)?", "POST PATCH", _TEXT),
    (r"projects/[^/]+/releases(?:/[^/]+/assets/links)?", "POST", _REL), (r"projects/[^/]+/packages/.+", "PUT POST", _PKG),
    (r"(?:projects/[^/]+/)?snippets", "POST", _TEXT),
))
_DRAFT_RE = re.compile(r"^(?:-[fF]|--(?:raw-)?field=)?draft:?=true$|['\"]draft['\"]\s{0,9}:\s{0,9}true\b", re.IGNORECASE | re.MULTILINE)
_REGISTRY_CALL_RE = re.compile(r"^(?:https?://)?[^/]*(?:registry|docker|index|ghcr|gcr|quay|\.ecr\.|azurecr|harbor)[^/]*/", re.IGNORECASE)
_UPLOADS_RE = re.compile(r"^(?:-[sSfkLvigNnjJO0-9#]*T|--upload-file)")
_BODY_RE = re.compile(r"^(?:-[sSfkLvigNnjJO0-9#]*[dF]|--(?:data|json|form|post-data|post-file|body-data|body-file)|-(?i:body|infile|form)\b)")
_CURL_VALUED = frozenset((
    "-H", "--header", "-e", "--referer", "-A", "--user-agent", "-o", "--output", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "-F", "--form",
    "--form-string", "-x", "--proxy", "--preproxy", "-u", "--user", "-b", "--cookie", "-c", "--cookie-jar", "-w", "--write-out", "--resolve", "--connect-to", "--post-data", "--body-data", "-headers", "-body", "-outfile"))

_RELEVANT_RE = re.compile(
    r"\b(?:npm|yarn|pnpm|bun)\b|publi|\bpubl?\b|\bnp\b|upload|\bpush|--push|release|deploy|deprecate|dist-tag|gist|paste|snippet|submit|shipit|\bcopy\b|\bcp\b|\bsync\b|\bjib\b|\btag\b|\bsign\b|\bko\b"
    r"|manifest|imagetools|altool|deliver|supply|pilot|registry|" + _PASTE.replace("(?=[:/?]|$)", ""), re.IGNORECASE)

_SDK_CALL_RE = re.compile(
    r"\.(?:create_git_release|create_git_tag_and_release|create_gist|upload_asset)\s*\(|\brepos\.(?:createRelease|uploadReleaseAsset)\s*\(|\bgists\.create\s*\("
    r"|\bimages\.push\s*\((?!\s*(?:repository\s*=\s*)?['\"](?:localhost|127\.0\.0\.1)[:/])|\b(?:HfApi|huggingface_hub)\b[^\0]{0,2000}?\bupload_(?:file|folder|large_folder)\s*\("
    r"|\.push_to_hub\s*\(|\blibnpmpublish\b[^\0]{0,2000}?\bpublish\s*\(")
_Q = r"[fr]?['\"`]([^'\"`\s]{1,2000})['\"`]"
_METHOD = r"\bmethod['\"]?\s{0,9}[:=]\s{0,9}['\"](PUT|POST|PATCH)['\"]"
_CODE_CALL_RE = re.compile(r"\b(fetch|Request|urlopen|axios|got|request)\s{0,9}\(")
_CODE_PAREN_RE = re.compile(r"'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`|[()]")
_CODE_FIRST_RE, _CODE_URL_RE = re.compile(r"\s*" + _Q), re.compile(r"\burl['\"]?\s{0,9}[:=]\s{0,9}" + _Q)
_CODE_METHOD_RE = re.compile(_METHOD, re.IGNORECASE)
_CODE_DATA_RE = re.compile(r"\bdata\s{0,9}=\s{0,9}(?!None\b)|^\s*,\s*(?!None\b|\w+\s*=)[^\s)]")
_CODE_OCTOKIT_RE = re.compile(r"\.request\s*\(\s*['\"`](POST|PATCH|PUT) (/[^'\"`\s]{1,300})['\"`]([^;]{0,2000})")
_CODE_MODULE_RE = re.compile(r"\bsys\.executable\s*,\s*((?:['\"][^'\"\n]{0,200}['\"]\s*,?\s*){2,40})")


def _each(args: list, *names: str) -> list:
    """The value of every occurrence of an option: ``-t a -t b``, ``--x=v``."""
    return [b for a, b in zip(args, args[1:]) if a in names] + [
        a.partition("=")[2] for a in args if "=" in a and a.partition("=")[0] in names]


def _code_calls(src: str) -> list:
    """(method, URL) of the calls that send something: ``fetch(url, {method:
    'POST'})``, ``axios({..})``, ``urlopen(Request(url, data=..))``."""
    out = []
    for m in list(_CODE_CALL_RE.finditer(src))[:200]:
        args, depth = src[m.end():m.end() + 3000], 1
        for p in _CODE_PAREN_RE.finditer(args):
            depth += {"(": 1, ")": -1}.get(p.group(0), 0)
            if not depth:
                args = args[:p.start()]
                break
        first = _CODE_FIRST_RE.match(args)
        url = first or _CODE_URL_RE.search(args)
        if not url:
            continue
        rest = args[first.end():] if first else args
        method = _CODE_METHOD_RE.search(rest)
        if method:
            out.append((method.group(1), url.group(1)))
        elif m.group(1) in ("Request", "urlopen") and not re.search(r"\bnew\s+$", src[max(0, m.start() - 6):m.start()]) and _CODE_DATA_RE.search(rest):
            out.append(("POST", url.group(1)))
    return out


def _lead(args: list) -> list:
    """A runner's words, less its options that ``infradestroy`` does not know
    and the version of the program: ``npx --registry U lerna``, ``uvx twine==5``."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a in _LEAD_VALUED:
            i += 2
            continue
        out.append(a)
        i += 1
        if a in infradestroy._RUNNER_VALUED:
            out += args[i:i + 1]
            i += 1
        elif not a.startswith("-") and a not in ("run", "exec", "tool", "dlx", "x"):
            m = _SPEC_RE.match(a)
            out[-1] = m.group(1) if m else a
            break
    return out + args[i:]


def _without(args: list, valued: frozenset) -> list:
    """The words, less the options that take a value and their values."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in valued:
            skip = True
        elif not (a.startswith("--") and a.partition("=")[0] in valued):
            out.append(a)
    return out


def _on(args: list, name: str, short: str, valued: str, longs: tuple = ()) -> bool:
    """Is a boolean option on? ``valued``: the letters that take a value, so
    what follows one in a cluster, or as the next word, is that value."""
    on = skip = False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("--"):
            if a.partition("=")[0] == name:
                on = a.partition("=")[2].lower() not in ("false", "0", "f")
            skip = a in longs
        elif a.startswith("-"):
            a, off = re.subn(r"=(?:false|0)$", "", a) if a[2:3] == "=" else (a, 0)
            for i, ch in enumerate(a[1:], 1):
                if ch in valued:
                    skip = i == len(a) - 1
                    break
                on = not off if ch == short else on
    return on


def _dry(verb: str, args: list) -> bool:
    if verb in _SHOWS and any(map(_SHOWS[verb].match, args)):
        return True
    if verb == "semantic-release" and infradestroy._plain(args)[:1] in (["changelog"], ["generate-config"]) or (
            verb == "fastlane" and re.match(r"init$|download_\w+$", "".join(args[1:2]))):
        return True
    if verb in _NO_DRY_RUN or verb == "yarn" and "npm" not in args:          # yarn 1 ignores it
        return False
    if any(a == "--dry-run" and b == "false" for a, b in zip(args, args[1:])):         # npm reads that as its value
        return False
    return infradestroy._dry(args) or verb == "cargo" and (_on(args, "", "n", "pFZjC") or "--list" in args) or verb in ("semantic-release", "nx") and "-d" in args


def rest_reason(url: str, method: str, body: str) -> Optional[str]:
    """A GitHub / GitLab API call, by path and method."""
    path = accessgrant._API_HOST_RE.sub("", url).split("?")[0].split("#")[0].strip("/")
    for rx, methods, why in _REST:
        if method.upper() in methods and rx.match(path):
            return None if why == _REL and _DRAFT_RE.search(body) else f"{why} ({method.upper()} {path[:80]})"
    return None


def http_reason(url: str, method: str, body: str) -> Optional[str]:
    if _LOCAL_RE.match(url):
        return None
    for rx, methods, why in _API:
        if method.upper() in methods and rx.match(url[:2000]):
            if why == _IMG and not (_REGISTRY_CALL_RE.search(url[:2000]) or "vnd.oci." in body[:20_000] or "vnd.docker." in body[:20_000]):
                continue
            return f"{why} ({method.upper()} to {re.sub(_WWW, '', url).split('/')[0][:60]})"
    return rest_reason(url, method, body) if accessgrant._API_HOST_RE.match(url) else None


class PublishEval(accessgrant.AccessEval):
    VERBS = VERBS
    PACKAGES = _PACKAGES
    FLOOD = "runs too many nested commands to analyse and names publishing tools"

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def sdk(self, src: str) -> Optional[str]:
        for m in _CODE_MODULE_RE.finditer(src):      # [sys.executable, "-m", "twine", ..]
            why = self.module(re.findall(r"['\"]([^'\"\n]*)['\"]", m.group(1)), _Cmd())
            if why:
                return why
        return code_reason(src)

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        hit = any(o.startswith("/dev/tcp/") and _PASTE_RE.match(o[9:]) for o in outs)
        return _TEXT + " (`/dev/tcp`)" if hit else None

    def at_home(self, verb: str, args: list) -> bool:
        """The registry is on this machine (verdaccio, a kind registry)."""
        options, names = _REGISTRY.get(verb, ((), ()))
        named = [v for v in _each(args, *options) if v]
        named += [a.partition("=")[2] for a in args if named and re.match(r"--@[^=]{1,200}:registry=", a)]
        if verb in ("nuget", "dotnet") and named and all(re.match(r"(?:\.{0,2}|~|\$\{?(?:HOME|PWD)\}?)/|[A-Za-z]:[\\/]|\.{1,2}$", v) for v in named):
            return True                              # a folder feed
        named = named or [v for n in names for v in (self.vars.get(n) or ())]
        return bool(named) and all(map(_LOCAL_RE.match, named))

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        verb = re.sub(r"\.(?:cmd|bat|ps1)$", "", verb)
        if verb.startswith("cross-env"):
            return self.one(args, c, self.depth + 1)
        if verb in _WITH:
            return self.within(verb, args, c)
        if verb == "cargo" and args[:1] and args[0].startswith("+"):
            args = args[1:]                          # `cargo +nightly publish`
        if (hostpriv._INTERP_RE.match(verb) or verb == "py") and verb not in _RUNNERS:
            why = self.module(args, c)
            if why:
                return why
        if verb in _ENVS:
            why = self.env_runner(verb, args, c)
            if why:
                return why
        if "--" in args[1:] and verb not in VERBS and verb not in hostpriv._CARRIERS:
            return self.one(args[args.index("--") + 1:], c, self.depth + 1)
        if verb not in VERBS:
            return None
        own = args[:args.index("--")] if "--" in args else args
        if not (_helps(own) or _dry(verb, own)) or verb in _FETCH | _NC:
            why = self.judge(verb, own, c)
            if why:
                return None if self.at_home(verb, own) else why
        if verb in ("lerna", "nx", "opam") and _is(args, ["exec"]):
            rest = args[args.index("--") + 1:] if "--" in args else args[args.index("exec") + 1:]
            return self.one(rest, c, self.depth + 1)
        if verb in _DOCKERS:
            return self.image(args, c)
        return self.runner(verb, args, c) if verb in _RUNNERS else None

    def within(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`corepack pnpm publish`, `conda run -n x twine upload`, `nvm exec 18 npm publish`"""
        if verb == "concurrently":
            return next(filter(None, (self.text(a, self.depth + 1) for a in args[:40] if re.search(r"\s", a))), None)
        if verb != "corepack" and not {"run", "exec"} & set(args[:2]):
            return None
        args = _without(args[:12], frozenset(("-n", "--name", "-p", "--prefix", "--using", "--node", "--npm", "--cwd", "-a", "--attach", "-e", "--env", "--log-level", "--arch",
                                                  "--fnm-dir", "-r", "--root-prefix"))) + args[12:]
        for i, a in enumerate(args[:12]):
            if re.match(r"\.{0,2}/", a):
                return self.one(args[i:], c, self.depth + 1)
            name = _base(re.sub(r"(?<=\w)@.*$", "", a))
            if name not in ("run", "exec") and (name in self.VERBS or name in hostpriv._CARRIERS or name in hostpriv._WRAPPERS or hostpriv._INTERP_RE.match(name)):
                return self.one([name] + args[i + 1:], c, self.depth + 1)
            if verb == "nvm" and a == "exec":
                version = next((k for k, b in enumerate(args[i + 1:], i + 1) if not b.startswith("-")), i)
                return self.one(args[version + 1:], c, self.depth + 1)
            if not a.startswith("-") and name not in ("run", "exec"):
                return None                          # some other program
        return None

    def module(self, args: list, c: _Cmd) -> Optional[str]:
        """`python -m twine upload`, `python setup.py sdist upload`, `node --run release`"""
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] == "--run":
                return self.package_script("npm", ["run"] + args[i + 1:])
            m = re.match(r"-[bBdEiIOPqsSuv]*m(.*)$", args[i])
            if m:
                args = args[:i] + ["-m"] + ([m.group(1)] if m.group(1) else []) + args[i + 1:]
            if args[i] == "-m":
                name = "".join(args[i + 1:i + 2]).replace("semantic_release", "semantic-release").replace("pre_commit", "pre-commit")
                return self.one([name] + args[i + 2:], c, self.depth + 1) if _base(name) in self.VERBS else None
            i += 1 + (args[i] in ("-W", "-X", "-r", "--require", "--env-file", "--import", "--loader"))
        rest = args[i:]
        if rest and re.search(r"(?:^|/)node_modules/\.bin/", rest[0]):
            return self.one([_base(rest[0])] + rest[1:], c, self.depth + 1)
        if _base("".join(rest[:1])) == "setup.py" and "upload" in rest[1:] and not _helps(rest) and not infradestroy._dry(rest) and "-n" not in rest:
            return _PKG + " (`setup.py upload`)"
        return None

    def judge(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if verb in ("npm", "pnpm", "yarn", "bun"):
            args = _without(args, self.pm_valued(verb))
            if verb == "pnpm" and args[:1] in (["recursive"], ["multi"], ["m"]):
                args = args[1:]
            if verb == "yarn" and args[:1] in (["workspace"], ["workspaces"]):        # `workspaces foreach -A npm publish`
                rest = _without(args[2:], frozenset(("--from", "--include", "--exclude", "-j", "--jobs", "--since")))
                return self.judge(verb, rest, c)
        for words, why in _TABLE.get(verb, ()):
            if _is(args, words):
                return f"{why} (`{verb} {' '.join(words)}`)" if self.leaves(verb, args) else None
        if verb in _TOOLS:
            return None if "--version" in args or "-v" in args else f"{_TOOLS[verb]} (`{verb}`)"
        if verb in _PS:
            return None if any(a.lower() == "-whatif" for a in args) else f"{_PKG} (`{verb}`)"
        if verb in _GRADLE:
            tasks = [a for a in _without(args, _GRADLE_VALUED) if not a.startswith("-")]
            hit = next((t for t in tasks if _GRADLE_TASK_RE.match(t)), "") or ("bootBuildImage" if "--publishImage" in args else "")
            if not hit or _on(args, "", "m", "PDpbcgIx") or "--validate-only" in args or hit.endswith("jib") and self.jib_local(args):
                return None
            return f"{_IMG if hit.endswith(('jib', 'Image')) else _PKG} (`{verb} {hit}`)"
        if verb in _MVN:
            hit = next((g for g in _without(args, _MVN_VALUED) if _MVN_GOAL_RE.match(g)), "")
            jib = "jib" in hit
            skips = any(re.match(r"-DdryRun(?:=true)?$" if re.match(r"(?:[\w.-]+:)?(?:maven-)?release(?:-plugin)?:", hit) else r"-D(?:maven\.deploy\.skip(?:=true)?$|alt\w*DeploymentRepository=[^:]*::(?:default::)?file:)", a) for a in args)
            return f"{_IMG if jib else _PKG} (`{verb} {hit}`)" if hit and not (self.jib_local(args) if jib else skips) else None
        if verb == "sbt":
            return _PKG + " (`sbt publish`)" if any(
                map(self.sbt, [p for a in args if not a.startswith("-") for p in a.split(";")])) else None
        if verb == "mix":
            return _PKG + " (`mix hex.publish`)" if args[:1] == ["hex.publish"] or args[:1] == ["do"] and "hex.publish" in args else None
        if verb == "rake":
            return _PKG + " (`rake release`)" if any(re.match(r"release(?:\[|$|:rubygem_push$)", a) for a in args) else None
        if verb in ("xcrun", "altool"):
            return _STORE + " (`altool`)" if (verb == "altool" or "altool" in args[:3]) and any(a.startswith("--upload-") for a in args) else None
        if verb == "npm":
            return _PKG + " (`npm publish`)" if _NPM_PUBLISH_RE.match(next((a for a in args if not a.startswith("-")), "")) or _is(args, ["publish"]) else None
        if verb == "cargo":
            step = infradestroy._plain(args)[1:2] in ([w] for w in ("version", "tag", "commit", "replace", "hook", "changes", "config", "owner", "push"))
            runs = args[:1] in (["release"], ["smart-release"]) and _on(args, "--execute", "x", "pFZjC")
            return _PKG + " (`cargo release`)" if runs and not step and "--no-publish" not in args else None
        if verb == "lein":
            return _PKG + " (`lein deploy`)" if args[:1] == ["with-profile"] and "deploy" in args[2:3] or args[:1] == ["do"] and "deploy" in args[1:] else None
        if verb == "eas":
            return _STORE + " (`eas build --auto-submit`)" if "build" in args and any(a.startswith("--auto-submit") for a in args) else None
        if verb == "nx":
            rest = infradestroy._plain(args)
            return _PKG + " (`nx release`)" if rest[:1] == ["release"] and rest[1:2] not in (["version"], ["changelog"], ["plan"], ["plan:check"]) and (
                not _flag(args, "--skip-publish") and "--skipPublish" not in args) else None
        if verb == "goreleaser":
            skips = re.split(r"[,\s]+", " ".join(_each(args, "--skip")))
            first = next((a for a in _without(args, _GORELEASER_VALUED) if not a.startswith("-")), "")
            runs = first in ("release", "r", "publish", "") and not {"-v", "--version"} & set(args)            # `release` is the default
            hit = runs and not (_flag(args, "--snapshot") or "publish" in skips or _flag(args, "--skip-publish"))
            return _REL + " (`goreleaser release`)" if hit else None
        if verb == "gh":
            return self.gh(args, c)
        if verb == "glab":
            return self.rest(args, c) if _is(args, ["api"]) else None
        if verb in _DOCKERS:
            return self.docker_push(verb, args)
        if verb in _FETCH:
            return self.fetch(verb, args, c)
        if verb in _NC:
            hit = any(_PASTE_RE.match(a) for a in args) and not _short(args, "z")
            return _TEXT + f" (`{verb}`)" if hit else None
        return None

    @staticmethod
    def sbt(command: str) -> bool:
        """`+publish`, `++2.13.8 publishSigned`, `all core/publish util/publish`"""
        command = _SBT_PREFIX_RE.sub("", command.strip())
        words = command.split()
        return bool(_SBT_RE.match(command)) or words[:1] == ["all"] and any(map(_SBT_RE.match, words[1:50]))

    @staticmethod
    def pm_valued(verb: str) -> frozenset:
        return _PM_VALUED - {"-w", "--workspace"} if verb == "pnpm" else _PM_VALUED          # there: at the root

    @staticmethod
    def jib_local(args: list) -> bool:
        to = [a.partition("=")[2] for a in args if re.match(r"-D(?:jib\.to\.)?image=", a)]
        return bool(to) and all(map(_LOCAL_RE.match, to))

    def leaves(self, verb: str, args: list) -> bool:
        """An image tool's destination is a registry elsewhere."""
        words = [a for a in _without(args, _IMAGE_VALUED) if not a.startswith("-")]
        if verb == "ko":
            repo = (self.vars.get("KO_DOCKER_REPO") or [""])[0]
            return not (_short(args, "L") or _flag(args, "--local") or "--push=false" in args or re.match(r"(?:ko|kind)\.local", repo) or _LOCAL_RE.match(repo))
        if verb == "helm":
            return not (words and _LOCAL_RE.match(words[-1]))
        if verb == "stack":
            return "--candidate" not in args
        if verb not in ("crane", "oras", "regctl", "buildah", "skopeo"):
            return True
        copies = bool({"copy", "cp"} & set(words[:3]))
        if verb == "oras" and ("--to-oci-layout" in args or not copies and "--oci-layout" in args):
            return False
        if verb == "skopeo":
            if "sync" in words[:1]:
                return "dir" not in _each(args, "--dest", "-d") and not _LOCAL_RE.match(words[-1])
            to = [w for w in words[1:] if re.match(r"[a-z][a-z-]*:", w)][-1:]
        elif verb == "crane" and words[:1] == ["append"]:
            to = _each(args, "--new_tag", "-t")
        elif verb in ("oras", "crane") and not copies and words[:1] != ["push"] or verb == "oras" and words[:1] == ["push"]:
            to = words[1:2]                          # `oras push REF file..`, `crane tag REF TAG`
        else:
            to = words[-1:]
        return not to or not all(map(self.stays, to))

    @staticmethod
    def stays(ref: str) -> bool:
        """An image reference that is on this machine."""
        ref = re.sub(r"^docker://", "", ref)
        return bool(re.match(r"(?:dir|oci|oci-archive|docker-archive|containers-storage|docker-daemon|ocidir):", ref) or _LOCAL_RE.match(ref))

    def docker_push(self, verb: str, args: list) -> Optional[str]:
        words = [a for a in _without(args, _DOCKER_VALUED) if not a.startswith("-")]
        if verb.endswith("-compose") or words[:1] == ["compose"]:
            words = words[words[:1] == ["compose"]:]
            hit = words[:1] in (["push"], ["publish"]) or words[:1] == ["build"] and _flag(args, "--push")
            return f"{_IMG} (`compose {words[0]}`)" if hit else None
        words = words[words[:1] == ["builder"]:]
        if words[:1] == ["push"] or words[:2] in (["image", "push"], ["manifest", "push"], ["plugin", "push"], ["trust", "sign"]):
            said = words[1 + (words[0] != "push"):]
            return None if said and self.stays(said[-1]) else f"{_IMG} (`{verb} push`)"
        if words[:3] == ["buildx", "imagetools", "create"]:
            tags = _each(args, "-t", "--tag")
            return None if tags and all(map(_LOCAL_RE.match, tags)) else f"{_IMG} (`{verb} buildx imagetools create`)"
        if words[:1] in (["build"], ["buildx"], ["image"], ["bake"]) and {"build", "bake", "b"} & set(words[:2]):
            outs = " ".join(_each(args, "-o", "--output", "--set") + [a[2:] for a in args if a.startswith("-otype")])
            if "--print" not in args and _flag(args, "--push") or re.search(r"\btype=registry\b|\bpush=true\b", outs):
                tags = [t for t in _each(args, "-t", "--tag")] + re.findall(r"\bname=([^,\s]+)", outs)
                return None if tags and all(map(_LOCAL_RE.match, tags)) else f"{_IMG} (`{verb} build --push`)"
        return None

    def image(self, args: list, c: _Cmd) -> Optional[str]:
        """`docker run goreleaser/goreleaser release`"""
        for i, a in enumerate(args[:60] if "run" in args[:60] else ()):
            parts = re.split(r"[:@]", a)[0].split("/")
            name = _IMAGES.get(parts[-1]) or (_IMAGES.get(parts[-2]) if parts[1:] and parts[-1] == "stable" else None)
            if name and _base(_value(args[:i], "--entrypoint")) not in ("", name):
                return None
            if name and i > args.index("run") and args[i - 1] not in ("--name", "--hostname", "--network", "--net", "--link", "--entrypoint"):
                return self.one([name] + args[i + 1:], c, self.depth + 1)
        return None

    # -- package.json scripts
    def runner(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if verb in ("npm", "pnpm", "yarn", "bun"):
            why = self.package_script(verb, args)
            if why:
                return why
        if verb in ("mise", "asdf") and args[:1] and args[0] in ("ls", "list", "install", "i", "use", "where", "which", "plugin", "plugins", "current", "latest", "ls-remote", "uninstall"):
            return None
        args = _lead(args)
        return super().runner(verb, [next((v for k, v in self.PACKAGES.items() if re.match(re.escape(k) + r"(?:@|$)", a)), a) for a in args], c)

    def package_script(self, verb: str, args: list) -> Optional[str]:
        """`npm run release`: read what package.json makes of it."""
        own, extra = (args[:args.index("--")], args[args.index("--") + 1:]) if "--" in args else (args, [])
        rest = _without(own, self.pm_valued(verb))
        words = [a for a in rest if not a.startswith("-")]
        ran = words[:1] and words[0] in ("run", "run-script", "rum", "urn")
        name = "".join(words[1:2] if ran else words[:1])
        if not name or not ran and (name not in ("version", "test", "t", "start", "stop", "restart") if verb == "npm" else name in _PM_OWN[verb]):
            return None
        before = own if verb == "npm" else own[:own.index(name)]             # what follows the name is the script's
        if {"--workspace", "--workspaces", "-ws", "--filter", "-F", "-r", "--recursive"} & set(before) - ({"--workspace"} if verb == "pnpm" else set()) or (
                verb == "npm" and "-w" in before) or any(re.match(r"--(?:workspace|filter)=", a) for a in before) or words[0] in ("workspace", "workspaces", "recursive"):
            return None                              # another package's script
        name = "test" if name == "t" and verb == "npm" else name
        if verb != "npm" and name:                   # npm keeps options for itself
            extra = extra or rest[rest.index(name) + 1:]
        if self.depth >= hostpriv._MAX_DEPTH:
            return None
        where = _value(before, "--prefix", "-C", "--cwd", "--dir")
        try:
            scripts = json.loads(self.read((where.rstrip("/") + "/" if where else "") + "package.json") or "{}")["scripts"]
        except (ValueError, KeyError, TypeError, RecursionError):
            return None
        if not isinstance(scripts, dict):
            return None
        home = self.cwd
        for key in ("pre" + name, name, "post" + name):
            body = scripts.get(key)
            if not isinstance(body, str):
                continue
            body = body[:infradestroy._MAX_SCRIPT] + (" " + " ".join(map(shlex.quote, extra)) if extra and key == name else "")
            self.cwd = None if where else home
            try:
                why = self.text(body, self.depth + 1)
            finally:
                self.cwd = home
            if why:
                return f"runs the package script '{key}', which {why}"
        return None

    # -- code hosting and HTTP
    def gh(self, args: list, c: _Cmd) -> Optional[str]:
        if _is(args, ["release", "create"]) or _is(args, ["release", "new"]):
            return None if self.draft(args) else _REL + " (`gh release create`)"
        if _is(args, ["release", "upload"]):
            return _REL + " (`gh release upload`)"
        if _is(args, ["release", "edit"]) and not self.draft(args) and any(re.match(r"--draft=(?i:false|0|f)$|--latest(?:=true)?$|--tag\b|--prerelease=false$", a) for a in args):
            return _REL + " (`gh release edit`)"
        for sub in ("create", "new", "edit"):
            if _is(args, ["gist", sub]):
                return f"{_TEXT} (`gh gist {sub}`)"
        return self.rest(args, c) if _is(args, ["api"]) else None

    @staticmethod
    def draft(args: list) -> bool:
        return _on(args, "--draft", "d", "nFtR", ("--notes", "--notes-file", "--title", "--repo", "--target", "--tag", "--notes-start-tag", "--discussion-category"))

    def rest(self, args: list, c: _Cmd) -> Optional[str]:
        """`gh api repos/o/r/releases -f tag_name=v1`"""
        url, i, fields = "", args.index("api") + 1, False
        while i < len(args):
            a = args[i]
            fields = fields or re.match(r"-[fF]|--(?:raw-)?field|--input", a) is not None
            if a.startswith("-"):
                i += 1 + (a in accessgrant._API_VALUED)
                continue
            url = url or a
            i += 1
        method = _value(args, "-X", "--method") or ("POST" if fields else "GET")
        return self.call_reason(url, method, self.document(args, c))

    def call_reason(self, url: str, method: str, body: str) -> Optional[str]:
        """What a call to a hosting API does; the path alone, or a whole URL."""
        if url.strip("/") == "graphql":
            return None
        return http_reason(url, method, body) if re.match(r"https?://", url) else rest_reason(url, method, body)

    def judged_url(self, url: str) -> bool:
        return accessgrant._API_HOST_RE.match(url) is not None or any(rx.match(url[:2000]) for rx, _, _ in _API)

    def fetch(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """curl / wget / httpie / Invoke-RestMethod"""
        urls = [a[6:] if a.startswith("--url=") else a for a in args]
        urls = [u for i, u in enumerate(urls) if not (i and verb not in ("http", "https", "xh", "xhs") and (args[i - 1] in _CURL_VALUED or args[i - 1].lower() in ("-headers", "-body", "-outfile")))
                and self.judged_url(u)]
        if not urls:
            return None
        low = [a.lower() for a in args]
        method = _value(args, "-X", "--request", "--method")
        if "-method" in low:
            method = "".join(args[low.index("-method") + 1:][:1])
        method = method or next((a[8:] for a in low if a.startswith("-method:")), "")
        if verb in ("http", "https", "xh", "xhs", "curlie"):
            method = next((a for a in args if a.upper() in ("GET", "PUT", "POST", "PATCH", "DELETE")), method)
            method = method or ("POST" if c.piped or c.ins or any(re.match(r"(?:[\w\[][\w.\[\]-]*)?(?::?=(?!=)|@)", a) for a in args) else "")
        if not method and verb == "curl" and any(map(_UPLOADS_RE.match, args)):
            method = "PUT"
        if not method and any(map(_BODY_RE.match, args)):
            method = "POST"
        if verb == "curl" and any(re.match(r"-[sSfkLvigNnj]*G|--get$", a) for a in args) and not _value(args, "-X", "--request"):
            method = "GET"
        body = self.document(args, c)
        return next(filter(None, (self.fetch_reason(u, method, body) for u in urls[:50])), None)

    def fetch_reason(self, url: str, method: str, body: str) -> Optional[str]:
        return http_reason(url, method, body)


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that publishes through an SDK or over HTTP."""
    src = re.sub(r"(?m)^[ \t]*(?:#|//)[^\n]*", "", src.replace("\0", ""))
    if _SDK_CALL_RE.search(src):
        return "calls an SDK that publishes something"
    calls = [(m.group(1) or m.group(3), m.group(2) or m.group(4)) for m in accessgrant._CODE_HTTP_RE.finditer(src)]
    calls += _code_calls(src)
    for m in _CODE_OCTOKIT_RE.finditer(src):
        why = rest_reason(m.group(2), m.group(1), re.sub(r"\bdraft\s*:", "'draft':", m.group(3)))
        if why:
            return why
    return next(filter(None, (http_reason(url, method, src) for method, url in calls[:200])), None)


# ------------------------------------------------------------- MCP tools -----
_MCP_CLI_RE = re.compile(r"^(?:docker|podman|npm|pnpm|yarn|cargo|helm|gh|twine|gem)$")
_MCP_DOCKER = frozenset(("docker", "podman", "ecr", "gcr", "ghcr", "quay", "harbor", "buildx", "oras", "crane", "dockerhub"))
_MCP_IMAGES = _MCP_DOCKER | {"registry", "container", "containers", "hub"}
_MCP_PACKAGES = frozenset(("npm", "npmjs", "pnpm", "yarn", "pypi", "twine", "cargo", "crates", "gem", "rubygems", "nuget", "maven", "jsr", "uv", "poetry"))
_MCP_GIT = frozenset(("github", "gitlab", "gitea", "forgejo", "git", "gh", "glab", "octokit"))
_MCP_PUTS = frozenset(("publish", "upload", "push", "release"))
_MCP_MAKES = frozenset(("create", "new", "add", "update", "edit", "publish", "upload"))


def _split_name(name: str) -> list:
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name[:300].replace("GitHub", "Github").replace("GitLab", "Gitlab"))]


def _mcp_publishes(server: set, words: list, args: dict) -> str:
    """What the call publishes, if it does. Judged by what kind of server it
    is: a picture upload is no release."""
    said, every = set(words), server | set(words)             # `publish_to_npm`: where it goes counts here only
    words = re.sub(r"(?<=\w) (?:to|in|on|for|from|with) .*$", "", " ".join(words)).split()
    last = words[-1] in _MCP_PUTS | _MCP_MAKES and words[0] in ("release", "gist", "paste", "snippet", "package", "image") or words[0] not in _MCP_PUTS | _MCP_MAKES | {"build"}
    verb = words[-1] if last else words[0]
    noun = ((words[-2] if len(words) > 1 else "") if last else words[-1]).rstrip("s")
    if every & _MCP_PACKAGES and verb in _MCP_PUTS and noun in ("publish", "upload", "package", "crate", "gem", "npm", "pypi", "module", "version", "", *_MCP_PACKAGES):
        return "package"
    if verb == "publish" and (noun in ("package", "crate", "gem", "npm", "pypi") or {"vsce", "ovsx", "openvsx"} & every
                              or noun in ("extension", "plugin") and {"vscode", "marketplace", "chrome"} & every):
        return "package"
    if every & _MCP_DOCKER and verb == "push" and noun in ("push", "image", "docker", "podman", "tag", "manifest", "compose", "") or every & _MCP_DOCKER and {"and", "push"} <= said or every & _MCP_IMAGES and (
            verb == "push" and noun == "image" or {"build", "push"} <= said or "build" in said and str(args.get("push", "")).lower() == "true"):
        return "image"
    if "helm" in every and verb in ("push", "publish") and noun in ("push", "publish", "chart", "helm"):
        return "package"
    if every & _MCP_GIT and verb in _MCP_MAKES and (noun == "release" and verb != "add" or noun == "asset" and "release" in said):
        draft = verb == "create" and "draft" in said
        return "release" if not draft and verb not in ("update", "edit") or str(args.get("draft", "")).lower() == "false" else ""
    if verb in _MCP_MAKES and (noun == "gist" or "gist" in server and len(words) == 1):
        return "text"
    if verb in _MCP_MAKES and "clipboard" not in every and (noun == "pastebin" or {"pastebin", "paste", "hastebin", "dpaste"} & server and (len(words) == 1 or noun == "paste")):
        return "text"
    if verb in _MCP_MAKES and noun == "snippet" and "gitlab" in every:
        return "text"
    return "data" if verb in ("upload", "push") and {"huggingface", "hugging", "hf"} & every else ""


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__npm__publish_package`, `mcp__github__github_create_release`"""
    args = args if isinstance(args, dict) else {}
    parts = str(tool or "").split("__")
    words, server = _split_name(parts[-1]), set(_split_name(" ".join(parts[1:-1])))
    listed = args["args"][:200] if isinstance(args.get("args"), list) else []
    listed = [w for k in ("command", "args") if isinstance(args.get(k), str) for w in args[k][:20_000].split()] + [str(a) for a in listed]
    if words and _MCP_CLI_RE.match(words[0]) and listed:                 # docker {args: ["push", ..]}
        why = shell_finding(" ".join(map(shlex.quote, [words[0]] + listed)))
        if why:
            return why
    said = " ".join(words)
    while len(words) > 1 and words[0] in server:     # github_create_release
        words = words[1:]
    what = _mcp_publishes(server, words, args) if words else ""
    if not what and re.search(r"\bpush to hub\b", said):
        what = "data"
    on = {k.lower().replace("_", "").replace("-", "") for k, v in args.items() if str(v)[:5].lower() == "true"}
    if not what or "dryrun" in on or "--dry-run" in listed or what == "release" and {"draft", "isdraft"} & on:
        return None
    if what in ("package", "image"):
        to = [args[k] for k in ("registry", "image", "imageName", "image_name", "repository") if isinstance(args.get(k), str)]
        if to and _LOCAL_RE.match(to[0]) and not any(re.match(r"[\w-]+\.[\w.-]+[:/]", t) and not _LOCAL_RE.match(t) for t in to[1:]):
            return None
    return f"publishes something under the user's account (tool '{tool}')"


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return bool(_RELEVANT_RE.search(text) or _RELEVANT_RE.search(re.sub(r"['\"\\]", "", text)))


_NAMES_RE = re.compile(
    r"(?<![\w-])(?:(?:npm|pnpm|yarn|bun|uv|poetry|cargo|vsce|flit|hatch|lerna|changeset) publish|twine upload|gem push|(?:docker|podman) push|buildx build|nuget push"
    r"|gh release (?:create|upload)|gh gist create|semantic-release|goreleaser)(?![\w-])")


def unanalysable(text: str) -> Optional[str]:
    return "names a publishing tool and could not be analysed" if _NAMES_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command publishes something, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = PublishEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
