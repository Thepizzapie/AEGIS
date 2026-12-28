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
    "dotnet": (("nuget push", _PKG),), "nuget": (("push", _PKG),), "dart": (("pub publish", _PKG),), "flutter": (("pub publish", _PKG),),
    "pod": (("trunk push", _PKG),), "swift": (("package-registry publish", _PKG),), "luarocks": (("upload", _PKG),),
    "cabal": (("upload", _PKG),), "stack": (("upload", _PKG),), "conan": (("upload", _PKG),), "opam": (("publish", _PKG),),
    "ansible-galaxy": (("collection publish", _PKG),), "helm": (("push", _PKG), ("cm-push", _PKG)), "cr": (("upload", _PKG),),
    "vsce": (("publish", _STORE),), "ovsx": (("publish", _STORE),), "web-ext": (("sign", _STORE),), "eas": (("submit", _STORE),),
    "snapcraft": (("upload", _STORE), ("push", _STORE), ("release", _STORE)),
    "fastlane": (("deliver", _STORE), ("supply", _STORE), ("pilot upload", _STORE), ("run upload_to_app_store", _STORE),
                 ("run upload_to_play_store", _STORE), ("run upload_to_testflight", _STORE)),
    "hf": (("upload", _DATA), ("upload-large-folder", _DATA)),
    "glab": (("release create", _REL), ("release upload", _REL), ("snippet create", _TEXT)),
    "crane": (("push", _IMG), ("copy", _IMG), ("cp", _IMG), ("append", _IMG), ("tag", _IMG)),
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

# `npx @changesets/cli publish`: the package is not named like its command
_PACKAGES = {"@changesets/cli": "changeset", "@vscode/vsce": "vsce", "eas-cli": "eas", "huggingface_hub": "hf", "@intuit-auto/auto": "auto"}
_IMAGES = {"goreleaser": "goreleaser", "twine": "twine", "crane": "crane", "skopeo": "skopeo", "oras": "oras", "regctl": "regctl", "helm": "helm"}

_NPM_PUBLISH_RE = re.compile(r"pub(?:l(?:i(?:s(?:h)?)?)?)?$")      # npm takes any unambiguous prefix
_NO_DRY_RUN = frozenset(("gh", "glab", "docker", "podman", "nerdctl", "twine", "gem", "vsce", "ovsx", "crane", "hf", "huggingface-cli"))
_REGISTRY_OPTS = ("--registry", "--repository-url", "--publish-url", "--index", "--index-url", "--host", "--server", "--source", "--repo")
_REGISTRY_VARS = ("npm_config_registry", "NPM_CONFIG_REGISTRY", "TWINE_REPOSITORY_URL", "UV_PUBLISH_URL", "HATCH_INDEX_REPO",
                  "RUBYGEMS_HOST", "PDM_PUBLISH_REPO", "MATURIN_REPOSITORY_URL", "FLIT_INDEX_URL")
_GRADLE_TASK_RE = re.compile(r"^:?(?:[\w.-]{1,80}:){0,8}(?:publish(?!\w{0,200}(?:ToMavenLocal|ToLocal|ToTest)\w{0,40}$)\w{0,200}|uploadArchives|closeAndRelease\w{0,80}|jib)$")
_MVN_GOAL_RE = re.compile(r"^(?:deploy|(?:[\w.-]{1,80}:){0,2}(?:maven-)?(?:deploy|gpg|release|nexus-staging|central-publishing)(?:-maven)?(?:-plugin)?(?::[\w.-]{1,40})?"
                          r":(?:deploy|deploy-file|sign-and-deploy-file|perform|release|publish)(?:@[\w-]{1,40})?)$")
_SBT_RE = re.compile(r"(?:^|[\s;/+])(?:publish|publishSigned|sonatypeRelease|sonatypeBundleRelease|sonaRelease|ci-release)(?:[\s;]|$)")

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
    (_WWW + r"uploads\.github\.com/repos/", "POST", _REL), (_WWW + r"[^/]+/v2/.+/manifests/", "PUT", _IMG),
    (_WWW + _PASTE, "POST PUT", _TEXT),
))
# the path of a GitHub / GitLab API call
_REST = tuple((re.compile("^" + p + "$"), frozenset(m.split()), why) for p, m, why in (
    (r"repos/.+/releases", "POST", _REL), (r"repos/.+/releases/\d+", "PATCH", _REL), (r"gists(?:/\w+)?", "POST PATCH", _TEXT),
    (r"projects/[^/]+/releases(?:/[^/]+/assets/links)?", "POST", _REL), (r"projects/[^/]+/packages/.+", "PUT POST", _PKG),
    (r"(?:projects/[^/]+/)?snippets", "POST", _TEXT),
))
_DRAFT_RE = re.compile(r"['\"]?\bdraft['\"]?\s*[:=]+\s*true\b", re.IGNORECASE)
_UPLOADS_RE = re.compile(r"^(?:-[sSfkLvigNnj#]*T|--upload-file)")

_RELEVANT_RE = re.compile(
    r"publi|\bpubl?\b|\bnp\b|upload|\bpush|--push|release|deploy|deprecate|dist-tag|gist|paste|snippet|submit|shipit|\bcopy\b|\bcp\b|\bsync\b|\bjib\b|\btag\b|\bsign\b|\bko\b"
    r"|manifest|imagetools|altool|deliver|supply|pilot|registry|" + _PASTE.replace("(?=[:/?]|$)", ""), re.IGNORECASE)

_SDK_CALL_RE = re.compile(
    r"\.(?:create_git_release|create_git_tag_and_release|create_gist|upload_asset)\s*\(|\brepos\.(?:createRelease|uploadReleaseAsset)\s*\(|\bgists\.create\s*\("
    r"|\bimages\.push\s*\(|\b(?:HfApi|huggingface_hub)\b[^\0]{0,2000}?\bupload_(?:file|folder|large_folder)\s*\(|\.push_to_hub\s*\(|\blibnpmpublish\b[^\0]{0,2000}?\bpublish\s*\(")


def _each(args: list, *names: str) -> list:
    """The value of every occurrence of an option: ``-t a -t b``, ``--x=v``."""
    return [b for a, b in zip(args, args[1:]) if a in names] + [
        a.partition("=")[2] for a in args if "=" in a and a.partition("=")[0] in names]


def _dry(verb: str, args: list) -> bool:
    if verb in _NO_DRY_RUN:                          # there it is an error, or an option's value
        return False
    if any(a == "--dry-run" and b == "false" for a, b in zip(args, args[1:])):         # npm reads that as its value
        return False
    return infradestroy._dry(args) or verb in ("cargo", "changeset") and _short(args, "n") or verb in ("semantic-release", "nx") and "-d" in args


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
            return f"{why} ({method.upper()} to {re.sub(_WWW, '', url).split('/')[0][:60]})"
    return rest_reason(url, method, body) if accessgrant._API_HOST_RE.match(url) else None


class PublishEval(accessgrant.AccessEval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names publishing tools"

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def sdk(self, src: str) -> Optional[str]:
        return code_reason(src)

    def at_home(self, verb: str, args: list) -> bool:
        """The registry is on this machine (verdaccio, a kind registry)."""
        named = [v for v in _each(args, *_REGISTRY_OPTS) if v]
        if verb in ("nuget", "dotnet"):
            named += _each(args, "-s", "-Source", "-source")
            if named and all(re.match(r"\.{0,2}/|[A-Za-z]:[\\/]|\.{1,2}$", v) for v in named):
                return True                          # a folder feed
        named = named or [v for n in _REGISTRY_VARS for v in (self.vars.get(n) or ())]
        return bool(named) and all(map(_LOCAL_RE.match, named))

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        if verb.startswith("cross-env"):
            return self.one(args, c, self.depth + 1)
        if hostpriv._INTERP_RE.match(verb) and verb not in _RUNNERS:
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
        if verb in _DOCKERS:
            return self.image(args, c)
        return self.runner(verb, args, c) if verb in _RUNNERS else None

    def module(self, args: list, c: _Cmd) -> Optional[str]:
        """`python -m twine upload`, `python setup.py sdist upload`"""
        at = next((i for i, a in enumerate(args[:8]) if a == "-m"), None)
        if at is not None and all(a.startswith("-") for a in args[:at]):
            return self.one(args[at + 1:], c, self.depth + 1) if _base("".join(args[at + 1:at + 2])) in VERBS else None
        if _base("".join(args[:1])) == "setup.py" and "upload" in args[1:] and not _helps(args):
            return _PKG + " (`setup.py upload`)"
        return None

    def judge(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        for words, why in _TABLE.get(verb, ()):
            if _is(args, words):
                return f"{why} (`{verb} {' '.join(words)}`)" if self.leaves(verb, args) else None
        if verb in _TOOLS:
            return None if "--version" in args or "-v" in args else f"{_TOOLS[verb]} (`{verb}`)"
        if verb in _PS:
            return None if any(a.lower() == "-whatif" for a in args) else f"{_PKG} (`{verb}`)"
        if verb in _GRADLE:
            tasks = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and args[i - 1] in (
                "-x", "--exclude-task", "-p", "--project-dir", "-b", "--build-file", "-c", "--settings-file", "-I", "--init-script", "-g", "--task", "--tests"))]
            hit = next((t for t in tasks if _GRADLE_TASK_RE.match(t)), "") if not _short(args, "m") else ""
            return f"{_IMG if hit.endswith('jib') else _PKG} (`{verb} {hit}`)" if hit else None
        if verb in _MVN:
            goals = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and re.fullmatch(
                r"-(?:pl|f|P|rf|s|gs|t|T|l|D|am)|--(?:projects|file|settings|activate-profiles|resume-from|threads|log-file)", args[i - 1]))]
            skips = any(re.match(r"-D(?:maven\.deploy\.skip(?:=true)?$|alt\w*DeploymentRepository=[^:]*::(?:default::)?file:)", a) for a in args)
            hit = next((g for g in goals if _MVN_GOAL_RE.match(g)), "")
            return f"{_PKG} (`{verb} {hit}`)" if hit and not skips else None
        if verb == "sbt":
            return _PKG + " (`sbt publish`)" if any(_SBT_RE.search(a) for a in args if not a.startswith("-")) else None
        if verb in ("mix", "rake"):
            hit = args[:1] == ["hex.publish"] if verb == "mix" else any(re.match(r"release(?:\[|$)", a) for a in args)
            return f"{_PKG} (`{verb} {'hex.publish' if verb == 'mix' else 'release'}`)" if hit else None
        if verb in ("xcrun", "altool"):
            return _STORE + " (`altool`)" if (verb == "altool" or "altool" in args[:3]) and any(a.startswith("--upload-") for a in args) else None
        if verb == "npm":
            sub = next((a for a in infradestroy._plain(args)), "")
            return _PKG + " (`npm publish`)" if _NPM_PUBLISH_RE.match(sub) or _is(args, ["publish"]) else None
        if verb == "yarn":                           # `yarn workspaces foreach -A npm publish`, `yarn workspace x publish`
            return _PKG + " (`yarn publish`)" if args[:1] in (["workspaces"], ["workspace"]) and "publish" in args[2:] and "run" not in args else None
        if verb == "cargo":
            return _PKG + " (`cargo release`)" if args[:1] in (["release"], ["smart-release"]) and (_short(args, "x") or "--execute" in args) and "--no-publish" not in args else None
        if verb == "nx":
            rest = infradestroy._plain(args)
            return _PKG + " (`nx release`)" if rest[:1] == ["release"] and rest[1:2] not in (["version"], ["changelog"], ["plan"], ["plan:check"]) and (
                not _flag(args, "--skip-publish") and "--skipPublish" not in args) else None
        if verb == "goreleaser":
            skips = " ".join(_each(args, "--skip")).split(",")
            hit = (_is(args, ["release"]) or _is(args, ["publish"])) and not (_flag(args, "--snapshot") or "publish" in skips or _flag(args, "--skip-publish"))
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

    def leaves(self, verb: str, args: list) -> bool:
        """An image tool's destination is a registry elsewhere."""
        said = infradestroy._plain(args)
        if verb == "ko":
            repo = (self.vars.get("KO_DOCKER_REPO") or [""])[0]
            return not (_short(args, "L") or _flag(args, "--local") or "--push=false" in args or re.match(r"(?:ko|kind)\.local", repo) or _LOCAL_RE.match(repo))
        if verb in ("crane", "oras", "regctl", "buildah", "skopeo"):
            words = [a for a in args if not a.startswith("-")]
            if verb == "skopeo" and "sync" in words:
                return _value(args, "--dest", "-d") != "dir" and not _LOCAL_RE.match(words[-1])
            refs = [_value(args, "--new_tag", "-t")] if verb == "crane" and "append" in words else words[-1:] if (
                verb == "skopeo" or {"copy", "cp"} & set(words)) else [w for w in words[1:] if "/" in w]
            refs = [re.sub(r"^docker://", "", r) for r in refs]
            return not refs or not all(re.match(r"(?:dir|oci|oci-archive|docker-archive|containers-storage|docker-daemon|ocidir):", r) or _LOCAL_RE.match(r) for r in refs)
        if verb == "helm":
            return not (said and _LOCAL_RE.match(said[-1]))
        if verb == "stack":
            return not {"--candidate"} & set(args)
        return True

    def docker_push(self, verb: str, args: list) -> Optional[str]:
        words = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and args[i - 1] in (
            "-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory"))]
        if verb.endswith("-compose") or words[:1] == ["compose"]:
            words = words[words[:1] == ["compose"]:]
            return f"{_IMG} (`compose push`)" if words[:1] == ["push"] or words[:1] == ["build"] and _flag(args, "--push") else None
        words = words[words[:1] == ["builder"]:]
        if words[:1] == ["push"] or words[:2] in (["image", "push"], ["manifest", "push"], ["plugin", "push"]):
            said = words[1 + (words[0] != "push"):]
            local = said and (_LOCAL_RE.match(re.sub(r"^docker://", "", said[-1])) or re.match(r"(?:dir|oci|oci-archive|docker-archive):", said[-1]))
            return None if local else f"{_IMG} (`{verb} push`)"
        if words[:3] == ["buildx", "imagetools", "create"]:
            tags = _each(args, "-t", "--tag")
            return None if tags and all(map(_LOCAL_RE.match, tags)) else f"{_IMG} (`{verb} buildx imagetools create`)"
        if words[:1] in (["build"], ["buildx"], ["image"], ["bake"]) and {"build", "bake", "b"} & set(words[:2]):
            outs = " ".join(_each(args, "-o", "--output", "--set"))
            if _flag(args, "--push") or re.search(r"\btype=registry\b|\bpush=true\b", outs):
                tags = [t for t in _each(args, "-t", "--tag")] + re.findall(r"\bname=([^,\s]+)", outs)
                return None if tags and all(map(_LOCAL_RE.match, [t for t in tags if ":" in t or "/" in t] or [""])) else f"{_IMG} (`{verb} build --push`)"
        return None

    def image(self, args: list, c: _Cmd) -> Optional[str]:
        """`docker run goreleaser/goreleaser release`"""
        for i, a in enumerate(args[:60] if "run" in args[:60] else ()):
            parts = re.split(r"[:@]", a)[0].split("/")
            name = _IMAGES.get(parts[-1]) or (_IMAGES.get(parts[-2]) if parts[1:] and parts[-1] == "stable" else None)
            if name and i > args.index("run") and args[i - 1] not in ("--name", "--hostname", "--network", "--net", "--link", "--entrypoint"):
                return self.one([name] + args[i + 1:], c, self.depth + 1)
        return None

    # -- package.json scripts
    def runner(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        if verb in ("npm", "pnpm", "yarn", "bun"):
            why = self.package_script(verb, args)
            if why:
                return why
        return super().runner(verb, [next((v for k, v in _PACKAGES.items() if re.match(re.escape(k) + r"(?:@|$)", a)), a) for a in args], c)

    def package_script(self, verb: str, args: list) -> Optional[str]:
        """`npm run release`: read what package.json makes of it."""
        own, extra = (args[:args.index("--")], args[args.index("--") + 1:]) if "--" in args else (args, [])
        plain = infradestroy._plain(own)
        at = next((i for i, a in enumerate(own) if a in ("run", "run-script", "rum", "urn")), None)
        if at is not None:
            names = [a for a in own[at + 1:] if not a.startswith("-")][:1]
            extra = extra or (own[own.index(names[0], at) + 1:] if names and verb != "npm" else [])
        elif verb == "npm":
            names = plain[:1] if plain[:1] and plain[0] in ("version", "test", "start", "stop", "restart") else []
        else:
            names = plain[:1]
            extra = extra or (own[own.index(names[0]) + 1:] if names else [])
        if not names or self.depth >= hostpriv._MAX_DEPTH:
            return None
        where = _value(own, "--prefix", "-C", "--cwd", "--dir")
        try:
            scripts = json.loads(self.read((where.rstrip("/") + "/" if where else "") + "package.json") or "{}")["scripts"]
        except (ValueError, KeyError, TypeError, RecursionError):
            return None
        if not isinstance(scripts, dict):
            return None
        name, before = names[0], self.cwd
        for key in ("pre" + name, name, "post" + name):
            body = scripts.get(key)
            if not isinstance(body, str):
                continue
            body = body[:infradestroy._MAX_SCRIPT] + (" " + " ".join(map(shlex.quote, extra)) if extra and key == name else "")
            self.cwd = None if where else before
            try:
                why = self.text(body, self.depth + 1)
            finally:
                self.cwd = before
            if why:
                return f"runs the package script '{key}', which {why}"
        return None

    # -- code hosting and HTTP
    def gh(self, args: list, c: _Cmd) -> Optional[str]:
        if _is(args, ["release", "create"]) or _is(args, ["release", "new"]):
            return None if _flag(args, "--draft") or _short(args, "d") else _REL + " (`gh release create`)"
        if _is(args, ["release", "upload"]):
            return _REL + " (`gh release upload`)"
        if _is(args, ["release", "edit"]) and any(re.match(r"--draft=false$|--latest(?:=true)?$|--tag\b|--prerelease=false$", a) for a in args):
            return _REL + " (`gh release edit`)"
        for sub in ("create", "new", "edit"):
            if _is(args, ["gist", sub]):
                return f"{_TEXT} (`gh gist {sub}`)"
        return self.rest(args, c) if _is(args, ["api"]) else None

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
        body = self.document(args, c)
        if url.strip("/") == "graphql":
            return None
        method = _value(args, "-X", "--method") or ("POST" if fields else "GET")
        return http_reason(url, method, body) if re.match(r"https?://", url) else rest_reason(url, method, body)

    def fetch(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """curl / wget / httpie / Invoke-RestMethod"""
        urls = [a[6:] if a.startswith("--url=") else a for a in args]
        urls = [u for i, u in enumerate(urls) if not (i and args[i - 1] in ("-H", "--header", "-e", "--referer", "-A", "-o", "--output", "-d", "--data"))
                and (accessgrant._API_HOST_RE.match(u) or any(rx.match(u[:2000]) for rx, _, _ in _API))]
        if not urls:
            return None
        low = [a.lower() for a in args]
        method = _value(args, "-X", "--request", "--method")
        if "-method" in low:
            method = "".join(args[low.index("-method") + 1:][:1])
        if verb in ("http", "https", "xh", "xhs", "curlie"):
            method = next((a for a in args if a.upper() in ("GET", "PUT", "POST", "PATCH", "DELETE")), method)
            method = method or ("POST" if c.piped or c.ins or any(re.match(r"[\w\[][\w.\[\]-]*(?::?=(?!=)|@)", a) for a in args) else "")
        if not method and verb == "curl" and any(map(_UPLOADS_RE.match, args)):
            method = "PUT"
        if not method and any(accessgrant._BODY_RE.match(a) or verb == "curl" and accessgrant._CURL_BODY_RE.match(a) for a in args):
            method = "POST"
        if verb == "curl" and any(re.match(r"-[sSfkLvigNnj]*G|--get$", a) for a in args) and not _value(args, "-X", "--request"):
            method = "GET"
        body = self.document(args, c)
        return next(filter(None, (http_reason(u, method, body) for u in urls)), None)


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that publishes through an SDK or over HTTP."""
    src = src.replace("\0", "")
    if _SDK_CALL_RE.search(src):
        return "calls an SDK that publishes something"
    calls = [(m.group(1) or m.group(3), m.group(2) or m.group(4)) for m in accessgrant._CODE_HTTP_RE.finditer(src)]
    calls += [(m.group(2), m.group(1)) for m in accessgrant._FETCH_CALL_RE.finditer(src)]
    return next(filter(None, (http_reason(url, method, src) for method, url in calls[:200])), None)


# ------------------------------------------------------------- MCP tools -----
_MCP_RE = re.compile(
    r"^(?:(?:npm|pnpm|yarn|cargo|pypi|twine|gem|uv|poetry|jsr) (?:publish|upload|push)|(?:docker|podman|image|images|container) (?:image )?push"
    r"|(?:publish|release|upload|push)(?: \w+){0,2} (?:packages?|crates?|gems?|npm|pypi|extensions?|plugins?|images?|charts?|releases?|release assets?)(?: to \w+(?: \w+)?)?"
    r"|(?:create|new|add|update|edit)(?: \w+){0,2} (?:gists?|pastes?|pastebin|snippets?)|(?:create|new)(?: (?:github|gitlab|git|a|repo|repository|new))? releases?"
    r"|publish release|(?:gist|paste|snippet|release)s? (?:create|publish|upload))$")
_MCP_HOST_RE = re.compile(r"github|gitlab|gist|paste|snippet", re.IGNORECASE)


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__npm__publish_package`, `mcp__github__create_release`"""
    op = str(tool or "").split("__")[-1][:300]
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", op)]
    said = " ".join(words)
    if words == ["publish"] and re.search(r"npm|pypi|cargo|registry|package", str(tool), re.IGNORECASE):
        said = "npm publish"
    if words == ["push"] and re.search(r"docker|podman", str(tool), re.IGNORECASE):
        said = "docker push"
    if not _MCP_RE.match(said) or "snippet" in said and not _MCP_HOST_RE.search(str(tool).rsplit("__", 1)[0]):
        return None                                  # an editor's code snippets
    if any(args.get(k) in (True, "true") for k in ("draft", "dry_run", "dryRun", "dry-run")):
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
