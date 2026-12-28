"""publish-protect: commands that publish a package, image, release or paste."""
import json
import time

import pytest

from aegis import engine, publish, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "publish-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_PUBLISH", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_publish_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ASK = [
    # JavaScript
    "npm publish", "npm publish --access public", "npm --prefix pkg publish", "npm publ", "npm publish ./x.tgz --tag latest", "npm publish --dry-run=false",
    "npm publish --dry-run false", "npm publish --dry-run --no-dry-run", "npm dist-tag add x@1.0.0 latest", "npm deprecate x bad", "pnpm publish", "pnpm -r publish --no-git-checks",
    "pnpm --filter foo publish", "yarn publish", "yarn npm publish --access public", "yarn workspaces foreach -A npm publish", "yarn workspace foo npm publish", "bun publish",
    "deno publish", "npx jsr publish", "npx lerna publish from-package --yes", "npx @changesets/cli publish", "pnpm changeset publish", "npx semantic-release", "npx np", "npx -y release-it", "npx nx release", "nx release publish",
    # Python
    "twine upload dist/*", "python -m twine upload dist/*", "python3 -m build && twine upload -r pypi dist/*", "uv publish", "uv build && uv publish --token $T", "poetry publish --build",
    "flit publish", "hatch publish", "pdm publish", "maturin publish", "python setup.py sdist upload", "uvx twine upload dist/*", "poetry run twine upload dist/*", "pipx run twine upload dist/*",
    # other languages
    "cargo publish", "cargo publish -p core --allow-dirty", "cargo release patch --execute", "gem push x.gem", "bundle exec rake release", "mvn deploy", "mvn -B clean deploy -DskipTests", "./mvnw deploy", "mvn release:perform",
    "./gradlew publish", "./gradlew :lib:publishToSonatype closeAndReleaseSonatypeStagingRepository", "gradle publishPlugins", "gradle publishAllPublicationsToMavenRepository", "./gradlew jib", "sbt publishSigned", "sbt '; clean; publish'",
    "dotnet nuget push x.nupkg --source https://api.nuget.org/v3/index.json", "nuget push x.nupkg", "mix hex.publish", "dart pub publish --force", "pod trunk push x.podspec", "lein deploy clojars", "Publish-Module -Name x",
    # images and charts
    "docker push me/app:latest", "docker image push me/app", "podman push me/app docker://quay.io/me/app", "docker buildx build --push -t me/app .", "docker build --push -t me/app .", "docker buildx build -o type=registry -t me/app .",
    "docker buildx build --output type=image,name=me/app,push=true .", "docker compose push", "docker compose -f x.yml build --push", "docker-compose push web", "docker manifest push me/app:1", "docker buildx bake --push", "docker --config /tmp/x push me/app",
    "docker buildx imagetools create -t me/app:latest me/app:1", "skopeo copy docker://a/b docker://c/d", "crane push x.tar me/app", "crane copy a/b c/d", "oras push ghcr.io/me/x:1 f", "buildah push me/app", "ko build ./cmd/app", "helm push x.tgz oci://ghcr.io/me",
    # stores
    "vsce publish", "npx @vscode/vsce publish minor", "npx ovsx publish x.vsix", "eas submit -p ios", "npx eas-cli submit", "xcrun altool --upload-app -f x.ipa", "fastlane deliver", "hf upload me/x .", "huggingface-cli upload me/x .",
    # releases
    "gh release create v1.0 dist/x.zip", "gh release upload v1 x.zip --clobber", "gh release edit v1 --draft=false", "gh release create v1 --draft=false", "glab release create v1", "goreleaser release --clean",
    "gh api repos/o/r/releases -f tag_name=v1", "gh api -X POST /repos/o/r/releases --input r.json", "curl -X POST https://api.github.com/repos/o/r/releases -d '{\"tag_name\":\"v1\"}'",
    "curl --data-binary @x.zip 'https://uploads.github.com/repos/o/r/releases/1/assets?name=x.zip'",
    # gists and pastes
    "gh gist create notes.txt", "gh gist create --public a.py", "cat x | gh gist create -", "gh gist edit abc -a x", "gh api gists -f 'files[a][content]=x'", "curl -d @p.json https://api.github.com/gists", "glab snippet create -t x f",
    "cat log | curl -F 'f:1=<-' ix.io", "cat log | curl --data-binary @- https://paste.rs", "echo hi | nc termbin.com 9999", "cat x | pastebinit", "http POST https://dpaste.com/api/v2/ content=x",
    # registries over HTTP
    "curl -X PUT -H \"Authorization: Bearer $T\" -d @p.json https://registry.npmjs.org/x", "curl -F content=@x.whl https://upload.pypi.org/legacy/", "curl -X PUT https://index.example.io/v2/me/app/manifests/latest -d @m.json",
    # wrappers and carriers
    "sudo docker push me/app", "NPM_TOKEN=x npm publish", "npm run build && npm publish", "bash -c 'npm publish'", "ssh h 'docker push me/app'", "ls | xargs -n1 npm publish", "for p in a b; do npm publish $p; done", "(cd pkg && npm publish)",
    "op run -- npm publish", "doppler run --command 'npm publish'", "docker run --rm -v $PWD:/w goreleaser/goreleaser release", "docker run --rm node npm publish", "X=publish; npm $X", "n''pm pub\"lish\"", "timeout 60 npm publish",
    "python3 -c \"import subprocess; subprocess.run(['npm','publish'])\"", "node -e \"require('child_process').execSync('npm publish')\"", "python3 -c \"import os; os.system('twine upload dist/*')\"",
    "python3 -c \"import requests; requests.post('https://dpaste.com/api/v2/', data={'content': s})\"", "python3 -c \"from huggingface_hub import HfApi; HfApi().upload_folder(repo_id='a/b', folder_path='.')\"",
    "npm publish --registry http://localhost:4873; npm publish",
]
PASS = [
    "npm publish --dry-run", "npm pack", "npm run publish-docs", "npm view x dist-tags", "npm dist-tag ls x", "npm install", "npm publish --help", "npm help publish", "npm test -- publish", "pnpm publish --dry-run", "npm run publish:check",
    "npm publish --registry http://localhost:4873", "npm_config_registry=http://127.0.0.1:4873 npm publish", "yarn install", "yarn workspace foo run publish-check", "npx changeset", "npx changeset version", "npx semantic-release --dry-run", "npx nx release version", "npx nx release --dry-run", "npx lerna version",
    "twine check dist/*", "twine upload --repository-url http://localhost:8080 dist/*", "uv build", "uv publish --dry-run", "poetry build", "poetry publish --dry-run", "python setup.py sdist bdist_wheel", "python -m build", "python upload.py",
    "cargo publish --dry-run", "cargo publish -n", "cargo release patch", "cargo build --release", "cargo package", "gem build x.gemspec", "rake build", "mvn package", "mvn install", "mvn deploy -Dmaven.deploy.skip=true", "mvn -pl deploy package", "mvn -f deploy verify",
    "./gradlew build", "./gradlew publishToMavenLocal", "./gradlew jibDockerBuild", "./gradlew build -x publish", "gradle help --task publish", "sbt publishLocal", "sbt compile", "mix hex.info", "dart pub publish --dry-run", "dart pub get", "dotnet publish -c Release", "dotnet nuget push x.nupkg -s ./feed",
    "docker build -t me/app .", "docker pull me/app", "docker push localhost:5000/app", "docker tag a b", "docker buildx build --load -t x .", "docker buildx build --push -t localhost:5000/x .", "docker compose up -d", "docker compose build", "docker images push", "docker compose logs push",
    "skopeo inspect docker://a/b", "skopeo copy docker://a/b dir:/tmp/x", "crane ls a/b", "crane digest a/b", "ko build --local ./cmd/app", "KO_DOCKER_REPO=kind.local ko build ./x", "helm package .", "helm pull x", "podman push x oci:/tmp/x",
    "vsce package", "eas build -p ios", "fastlane test", "xcrun simctl list", "hf download me/x",
    "gh release list", "gh release view v1", "gh release download v1", "gh release create v1 --draft", "gh release edit v1 --notes x", "goreleaser build --snapshot", "goreleaser release --snapshot --clean", "goreleaser release --skip=publish", "goreleaser check",
    "gh api repos/o/r/releases", "gh api repos/o/r/releases/latest --jq .tag_name", "gh api gists", "gh gist list", "gh gist view x", "curl https://api.github.com/repos/o/r/releases", "gh pr create --title 'npm publish' --body x",
    "curl https://registry.npmjs.org/x", "curl -s https://pypi.org/pypi/x/json", "curl https://pastebin.com/raw/x", "curl -o x https://transfer.sh/a/x", "wget https://0x0.st/x", "nc -z termbin.com 9999", "curl -X PUT http://localhost:5000/v2/x/manifests/1 -d @m",
    "echo npm publish", "grep -rn 'npm publish' .", "git commit -m 'npm publish now'", "git push", "git push --tags", "cat .github/workflows/publish.yml", "rg 'docker push' .", "man npm-publish", "which twine", "printf 'docker push x\\n' > notes.md",
    "python3 -c \"print('npm publish')\"", "python3 -c \"import requests; requests.get('https://dpaste.com/x.txt')\"", "vercel --prod", "kubectl apply -f x.yaml", "nx run-many -t build", "aws s3 cp x s3://b/",
]


@pytest.mark.parametrize("cmd", ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d and d.action == Action.ASK and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", PASS)
def test_passes(cmd):
    assert _sh(cmd) is None, cmd


@pytest.mark.parametrize("tool,args,hit", [
    ("mcp__npm__publish_package", {}, True), ("mcp__npm__publish", {}, True), ("mcp__docker__push_image", {}, True), ("mcp__docker__image_push", {}, True),
    ("mcp__github__create_release", {"tag_name": "v1"}, True), ("mcp__github__create_gist", {}, True), ("mcp__github__createGist", {}, True), ("mcp__gitlab__create_snippet", {}, True),
    ("mcp__github__upload_release_asset", {}, True), ("mcp__x__npm_publish", {}, True), ("mcp__pastebin__create_paste", {}, True),
    ("mcp__github__create_release", {"draft": True}, False), ("mcp__github__list_releases", {}, False), ("mcp__github__get_latest_release", {}, False), ("mcp__github__create_release_branch", {}, False),
    ("mcp__editor__create_snippet", {}, False), ("mcp__kafka__publish_message", {}, False), ("mcp__mqtt__publish", {}, False), ("mcp__github__push_files", {}, False), ("mcp__npm__search_packages", {}, False),
])
def test_mcp_tools(tool, args, hit):
    assert bool(_rule(_ev(tool, **args))) is hit


def test_mcp_shell_tool():
    assert _rule(_ev("mcp__shell__run_command", command="npm publish"))


def test_shell_script_that_is_run(tmp_path):
    (tmp_path / "rel.sh").write_text("#!/bin/bash\nset -e\nnpm ci\nnpm publish\n")
    assert "rel.sh" in _sh("./rel.sh", cwd=str(tmp_path)).message
    assert _sh("cat rel.sh", cwd=str(tmp_path)) is None


def test_package_script_that_is_run(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {
        "release": "npm run build && changeset publish", "build": "tsc", "ship": "npm run release", "loop": "npm run loop", "prebuild2": "npm publish", "build2": "tsc",
        "postversion": "git push && npm publish", "pub": "npm publish", "bad": 3}}))
    (tmp_path / "sub").mkdir()
    cwd = str(tmp_path)
    for cmd in ("npm run release", "npm run ship", "yarn release", "pnpm release", "pnpm run release", "bun run release", "npm run build2", "npm version patch", "npm run-script release", "cd sub && npm --prefix .. run release"):
        d = _sh(cmd, cwd=cwd)
        assert d and "package script" in d.message, cmd
    for cmd in ("npm run build", "npm run loop", "npm run pub -- --dry-run", "yarn build", "npm run missing", "npm run bad", "npm run", "npm install", "yarn"):
        assert _sh(cmd, cwd=cwd) is None, cmd
    (tmp_path / "package.json").write_text("[" * 50_000)
    assert _sh("npm run release", cwd=cwd) is None


def test_writing_about_it_passes():
    assert _rule(_ev("Write", file_path="/r/app/rel.sh", content="npm publish\n")) is None


def test_modes_and_escapes(monkeypatch):
    cmd = "npm publish"
    assert _sh(cmd, Policy(publish={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(publish={"mode": "off"})) is None
    assert _sh(cmd, Policy(publish={"mode": "monitor"})) is None
    assert _sh(cmd, Policy(publish={"allow": ["^npm publish$"]})) is None
    assert _sh(cmd + "; twine upload x", Policy(publish={"allow": ["^npm publish$"]}))
    assert _sh(cmd + " # aegis-allow") is None
    monkeypatch.setenv("AEGIS_ALLOW_PUBLISH", "1")
    assert _sh(cmd) is None


def test_spawned_agent_cannot_escape(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker")
    assert _sh("npm publish # aegis-allow")


def test_agent_cannot_set_the_escape():
    assert engine.evaluate(_ev("Bash", command="AEGIS_ALLOW_PUBLISH=1 npm publish"), P).action != Action.ALLOW


def test_engine_and_policy_file(tmp_path):
    assert engine.evaluate(_ev("Bash", command="npm publish"), P).rule == RULE
    assert engine.evaluate(_ev("Bash", command="npm publish; cat ~/.aws/credentials"), P).action == Action.DENY
    f = tmp_path / "p.yaml"
    f.write_text("publish:\n  mode: deny\n")
    assert engine.evaluate(_ev("Bash", command="npm publish"), load_policy(str(f))).action == Action.DENY


def test_long_and_dense_input_is_fast():
    for cmd in ("npm view x; " * 8000, "$(" * 3000 + "npm publish", "a | " * 20000 + "npm publish", "curl " + "-H 'a: b' " * 10000 + "https://x.io", "x" * 300_000 + " npm publish",
                "python3 -c \"" + "HfApi huggingface_hub " * 4000 + "\"", "gradle " + "publish" * 25000 + "ToMavenLoca", "gradle " + "a:" * 60000 + "x", "mvn " + "a." * 60000 + ":b", "npm " + "-a b " * 30000 + "publish",
                "curl " + "https://x/v2/" * 12000, "sbt '" + "publish/" * 20000 + "'", "docker buildx build " + "-t a/b " * 25000 + "--push", "curl " + "a@" * 80000):
        t = time.time()
        _sh(cmd)
        assert time.time() - t < 3, cmd[:40]
    assert _sh("x" * 300_000 + " npm publish")


def test_never_raises_on_odd_input():
    for cmd in ("npm", "npm run", "docker", "docker push", "docker compose", "crane", "crane append", "helm push", "skopeo sync", "ko", "gh api", "glab api", "mvn", "gradle", "nc", "curl -X", "python -m", "npx", "yarn workspace", "npm --prefix", ")", "$(npm publish"):
        publish.PublishEval(None).text(cmd, 0)
