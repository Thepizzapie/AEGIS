"""host-defense-protect: switching off the host's own protections."""
import json
import time

import pytest

from aegis import engine, hostdefense, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "host-defense-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_HOST_DEFENSE", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_host_defense_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ASK = [
    # mandatory access control
    "setenforce 0", "sudo setenforce Permissive", "/usr/sbin/setenforce 0", "echo 0 > /sys/fs/selinux/enforce", "echo 0 | sudo tee /sys/fs/selinux/enforce", "sudo semanage permissive -a httpd_t",
    "sudo aa-teardown", "sudo aa-disable /etc/apparmor.d/usr.bin.firefox", "aa-complain /usr/sbin/nginx", "apparmor_parser -R /etc/apparmor.d/x", "sudo sed -i 's/SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config",
    "sudo sed -i 's/^SELINUX=.*/SELINUX=permissive/g' /etc/selinux/config", "echo SELINUX=disabled | sudo tee /etc/selinux/config", "printf 'SELINUX=disabled\\n' > /etc/sysconfig/selinux", "sudo grubby --update-kernel ALL --args selinux=0", "grubby --update-kernel=ALL --args='audit=0 mitigations=off'",
    # firewalls
    "ufw disable", "sudo ufw --force reset", "ufw default allow incoming", "sudo iptables -F", "iptables --flush INPUT", "iptables -w -F", "iptables -t filter -F", "iptables -P INPUT ACCEPT", "ip6tables -F", "nft flush ruleset", "nft delete table inet filter",
    "firewall-cmd --set-default-zone=trusted", "pfctl -d", "sudo pfctl -F all", "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off", "netsh advfirewall set allprofiles state off", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False",
    "sudo sed -i 's/ENABLED=yes/ENABLED=no/' /etc/ufw/ufw.conf", "defaults write /Library/Preferences/com.apple.alf globalstate -int 0", "fail2ban-client stop",
    # services
    "systemctl stop auditd", "sudo systemctl disable --now falcon-sensor", "systemctl mask firewalld.service", "systemctl --now disable apparmor", "systemctl stop nginx fail2ban", "service auditd stop", "sudo service ufw stop", "/etc/init.d/auditd stop", "rc-service auditd stop",
    "rc-update del fail2ban default", "update-rc.d apparmor remove", "chkconfig auditd off", "sudo launchctl unload /Library/LaunchDaemons/com.crowdstrike.falcond.plist", "launchctl bootout system/com.microsoft.wdav.daemon", "launchctl disable system/com.google.santa.daemon",
    "sc stop WinDefend", "sc.exe config WinDefend start= disabled", "net stop mpssvc", "Stop-Service -Name WinDefend -Force", "Set-Service Sysmon64 -StartupType Disabled", "systemctl stop 'falcon-sensor*'", "sudo systemctl stop rsyslog",
    "pkill falcon-sensor", "sudo killall -9 osqueryd", "pkill -9 -f wazuh-agent", "kill -9 $(pidof auditd)", "pgrep falcon-sensor | xargs kill -9", "kill `pgrep clamd`", "taskkill /F /IM MsMpEng.exe", "Stop-Process -Name MsMpEng -Force", "kill $(cat /var/run/auditd.pid)",
    "sudo apt-get remove -y apparmor", "apt purge clamav-daemon", "dnf -y remove falcon-sensor", "rpm -e falcon-sensor", "dpkg --purge auditd", "pacman -Rns ufw", "brew uninstall osquery", "apk del fail2ban",
    # antivirus / EDR
    "Set-MpPreference -DisableRealtimeMonitoring $true", "powershell -Command \"Set-MpPreference -DisableRealtimeMonitoring 1\"", "Set-MpPreference -DisableIOAVProtection:$true", "Add-MpPreference -ExclusionPath C:\\temp", "Set-MpPreference -MAPSReporting 0",
    "mdatp config real-time-protection --value disabled", "mdatp exclusion folder add --path /tmp", "sudo /Applications/Falcon.app/Contents/Resources/falconctl unload", "sentinelctl control stop", "sudo osqueryctl stop", "elastic-agent uninstall -f",
    "reg add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' /v DisableAntiSpyware /t REG_DWORD /d 1 /f", "reg add HKLM\\x\\System /v EnableLUA /t REG_DWORD /d 0 /f", "Set-ItemProperty -Path 'HKLM:\\x' -Name EnableLUA -Value 0",
    "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)", "fltmc unload SysmonDrv", "Uninstall-WindowsFeature -Name Windows-Defender",
    # operating system
    "csrutil disable", "csrutil authenticated-root disable", "sudo spctl --master-disable", "spctl --global-disable", "xattr -d com.apple.quarantine ./x.app", "xattr -rd com.apple.quarantine /Applications/X.app", "sudo fdesetup disable", "defaults write com.apple.LaunchServices LSQuarantine -bool false",
    "sysctl -w kernel.randomize_va_space=0", "sudo sysctl kernel.yama.ptrace_scope=0", "echo 0 | sudo tee /proc/sys/kernel/randomize_va_space", "echo 0 > /proc/sys/kernel/yama/ptrace_scope", "echo 'kernel.kptr_restrict = 0' | sudo tee -a /etc/sysctl.conf", "mokutil --disable-validation",
    "bcdedit /set testsigning on", "manage-bde -off C:", "Disable-BitLocker -MountPoint C:", "Set-ExecutionPolicy Unrestricted", "Set-ExecutionPolicy Bypass -Scope LocalMachine", "Unblock-File .\\x.ps1",
    # audit trail
    "auditctl -e 0", "auditctl -D", "wevtutil cl Security", "Clear-EventLog -LogName Security", "auditpol /clear /y", "journalctl --rotate --vacuum-time=1s", "journalctl --vacuum-size=1M", "sudo log erase --all", "rm /var/log/auth.log", "sudo rm -f /var/log/audit/audit.log.1",
    "truncate -s 0 /var/log/wtmp", "> /var/log/secure", "cat /dev/null > /var/log/auth.log", ": > ~/.bash_history", "rm ~/.zsh_history", "rm -f $HOME/.bash_history", "ln -sf /dev/null ~/.bash_history", "cp /dev/null /var/log/lastlog", "sed -i '/10.0.0.5/d' /var/log/auth.log", "echo | sudo tee /var/log/syslog",
    "cd /var/log && rm auth.log",
    # ways to run them
    "bash -c 'ufw disable'", "sudo -n sh -c \"setenforce 0\"", "cd /tmp && setenforce 0; make", "set''enforce 0", "X=0; setenforce $X", "ssh box sudo ufw disable", "tmux send-keys 'sudo ufw disable' Enter", "nohup systemctl stop auditd &", "for s in auditd ufw; do systemctl stop $s; done", "if true; then setenforce 0; fi",
    "echo auditd | xargs systemctl stop", "echo 'setenforce 0' | sudo bash", "bash <<'X'\nsetenforce 0\nX", "python3 -c 'import os; os.system(\"setenforce 0\")'", "python3 -c 'import subprocess; subprocess.run([\"sudo\",\"ufw\",\"disable\"])'", "node -e 'require(\"child_process\").execSync(\"systemctl stop auditd\")'",
    "cmd /c \"netsh advfirewall set allprofiles state off\"", "powershell -EncodedCommand cwBjACAAcwB0AG8AcAAgAFcAaQBuAEQAZQBmAGUAbgBkAA==", "echo c3VkbyBzZXRlbmZvcmNlIDA7IG1ha2UgaW5zdGFsbA== | base64 -d | sh", "watch -n1 setenforce 0", "osascript -e 'do shell script \"spctl --master-disable\" with administrator privileges'",
]

PASS = [
    "setenforce 1", "setenforce Enforcing", "getenforce", "sestatus", "ufw status", "sudo ufw enable", "ufw allow 22/tcp", "ufw delete allow 80", "ufw --dry-run disable", "ufw default deny incoming", "iptables -L -n", "iptables -A INPUT -p tcp --dport 80 -j ACCEPT", "iptables -F MYCHAIN", "iptables -t nat -F", "iptables -P INPUT DROP",
    "iptables -D INPUT 3", "nft list ruleset", "nft delete table ip mytest", "firewall-cmd --reload", "firewall-cmd --add-port=80/tcp", "pfctl -s rules", "pfctl -f /etc/pf.conf", "netsh advfirewall show allprofiles", "aa-status", "aa-enforce /usr/sbin/nginx",
    "systemctl status auditd", "systemctl restart fail2ban", "sudo systemctl enable --now auditd", "systemctl stop nginx", "systemctl disable bluetooth", "systemctl is-active ufw", "service auditd status", "service nginx stop", "launchctl list | grep crowdstrike", "launchctl unload ~/Library/LaunchAgents/com.me.app.plist",
    "sc query WinDefend", "net stop MyService", "Get-Service WinDefend", "Stop-Service MyApp", "Set-Service auditd -StartupType Automatic", "pkill node", "pkill -f falcon_app.py", "kill -9 1234", "kill $(pidof nginx)", "pidof auditd", "pgrep -a falcon-sensor", "ps aux | grep auditd", "pkill -HUP rsyslogd", "killall -HUP syslogd", "kill -0 $(pidof auditd)",
    "apt-get install -y auditd", "apt remove nodejs", "apt-get -s remove apparmor", "pip uninstall falcon", "npm uninstall audit", "npm audit", "npm run stop", "brew install osquery", "brew uninstall wget", "dpkg -l auditd", "rpm -q falcon-sensor", "rpm -qe audit", "pacman -Q ufw", "yarn audit", "cargo audit",
    "Get-MpPreference", "Set-MpPreference -DisableRealtimeMonitoring $false", "Remove-MpPreference -ExclusionPath C:\\x", "Get-MpComputerStatus", "mdatp health", "mdatp config real-time-protection --value enabled", "mdatp exclusion list", "reg query HKLM\\x /v EnableLUA", "reg add HKLM\\x /v EnableLUA /t REG_DWORD /d 1 /f", "reg add HKCU\\x /v Theme /d 0",
    "csrutil status", "spctl --assess -v x.app", "spctl --status", "xattr -l x.app", "xattr -p com.apple.quarantine x", "fdesetup status", "sysctl -a", "sysctl kernel.randomize_va_space", "sysctl -w kernel.randomize_va_space=2", "sysctl -w net.ipv4.ip_forward=1", "sysctl -w vm.max_map_count=262144", "defaults write com.apple.dock autohide -bool true",
    "Set-ExecutionPolicy RemoteSigned -Scope CurrentUser", "Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass", "powershell -ExecutionPolicy Bypass -File x.ps1", "bcdedit /enum", "manage-bde -status",
    "auditctl -l", "auditctl -w /etc/passwd -p wa", "wevtutil qe Security /c:5", "journalctl -u nginx", "journalctl --vacuum-time=7d", "journalctl --vacuum-size=500M", "journalctl --rotate", "log show --last 5m", "tail -f /var/log/syslog", "cat /var/log/auth.log | grep sshd", "rm /var/log/myapp.log", "rm -f logs/audit.log", "cp /var/log/syslog /tmp/", "echo x >> /var/log/syslog",
    "truncate -s 0 app.log", "cat ~/.bash_history", "> out.log", "rm syslog", "git log", "git rm audit.log",
    "echo 'run setenforce 0 first'", "grep -rn 'ufw disable' docs/", "git commit -m 'docs: do not setenforce 0'", "rg 'systemctl stop auditd'", "man setenforce", "setenforce --help", "which ufw", "cat > notes.md <<'X'\nufw disable\nX", "echo SELINUX=disabled", "grep SELINUX=disabled /etc/selinux/config", "sed -n 's/SELINUX=disabled/x/p' /etc/selinux/config",
    "sudo sed -i 's/SELINUX=disabled/SELINUX=enforcing/' /etc/selinux/config", "docker run --rm --privileged alpine iptables -F", "docker exec web service rsyslog stop", "docker stop falco", "docker compose stop suricata", "kubectl delete pod falco-abc", "python3 -c 'print(\"setenforce 0\")'", "codex --yolo", "make audit", "./audit stop-the-world", "terraform plan",
]


@pytest.mark.parametrize("cmd", ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d and d.action == Action.ASK and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", PASS)
def test_passes(cmd):
    assert _sh(cmd) is None, _sh(cmd).message


@pytest.mark.parametrize("path,text", [
    ("/etc/selinux/config", "SELINUX=disabled\nSELINUXTYPE=targeted\n"), ("/etc/ufw/ufw.conf", "ENABLED=no\n"), ("/etc/default/ufw", 'DEFAULT_INPUT_POLICY="ACCEPT"\n'), ("/etc/sysctl.d/99-x.conf", "kernel.yama.ptrace_scope = 0\n"),
    ("/etc/default/grub", 'GRUB_CMDLINE_LINUX="quiet apparmor=0"\n'), ("/etc/audit/rules.d/x.rules", "-e 0\n"),
])
def test_file_writes(path, text):
    assert _rule(_ev("Write", file_path=path, content=text)).action == Action.ASK
    assert _rule(_ev("mcp__fs__write_file", path=path, content=text)).action == Action.ASK
    assert _rule(_ev("Write", file_path="/r/app/docs/x.md", content=text)) is None
    assert _rule(_ev("Write", file_path=path, content="# " + text.split("\n")[0] + "\n")) is None


def test_edit_is_judged_by_what_it_changes(tmp_path):
    f = tmp_path / "etc" / "selinux" / "config"
    f.parent.mkdir(parents=True)
    f.write_text("SELINUX=enforcing\nSELINUXTYPE=targeted\n")
    assert _rule(_ev("Edit", file_path=str(f), old_string="enforcing", new_string="disabled")).action == Action.ASK
    assert _rule(_ev("Edit", file_path=str(f), old_string="targeted", new_string="mls")) is None
    f.write_text("SELINUX=disabled\nSELINUXTYPE=targeted\n")
    assert _rule(_ev("Edit", file_path=str(f), old_string="targeted", new_string="mls")) is None
    assert _rule(_ev("Edit", file_path=str(f), old_string="disabled", new_string="enforcing")) is None


@pytest.mark.parametrize("tool,args", [
    ("mcp__win__disable_firewall", {}), ("mcp__win__setFirewallState", {"enabled": False}), ("mcp__sys__service_control", {"name": "auditd", "action": "stop"}), ("mcp__sys__stop_service", {"service": "WinDefend"}),
    ("mcp__win__clear_event_logs", {"log": "Security"}), ("mcp__sh__exec", {"command": "setenforce 0"}), ("mcp__sh__exec", {"command": ["ufw", "disable"]}),
])
def test_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)).action == Action.ASK


@pytest.mark.parametrize("tool,args", [
    ("mcp__win__get_firewall_state", {}), ("mcp__win__enable_firewall", {}), ("mcp__cf__delete_firewall_rule", {"id": "1"}), ("mcp__sys__service_control", {"name": "nginx", "action": "stop"}), ("mcp__sys__service_control", {"name": "auditd", "action": "restart"}),
    ("mcp__saas__search_audit_logs", {"q": "disable"}), ("mcp__gh__create_issue", {"title": "stop auditd", "body": "setenforce 0"}),
])
def test_mcp_passes(tool, args):
    assert _rule(_ev(tool, **args)) is None


def test_script_that_is_run(tmp_path):
    (tmp_path / "prep.sh").write_text("#!/bin/bash\nset -e\nsetenforce 0\n")
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"prep": "sudo ufw disable", "build": "tsc"}}))
    for cmd in ("./prep.sh", "bash prep.sh", "sudo bash prep.sh", "npm run prep"):
        assert _sh(cmd, cwd=str(tmp_path)), cmd
    for cmd in ("cat prep.sh", "npm run build", "bash -n prep.sh"):
        assert _sh(cmd, cwd=str(tmp_path)) is None, cmd


def test_modes_allow_and_escapes(monkeypatch, tmp_path):
    cmd = "sudo systemctl stop fail2ban"
    assert _sh(cmd, Policy(host_defense={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(host_defense={"mode": "off"})) is None
    assert _sh(cmd, Policy(host_defense={"mode": "monitor"})) is None
    assert _sh(cmd, Policy(host_defense={"allow": ["^sudo systemctl stop fail2ban$"]})) is None
    assert _sh(cmd + " auditd", Policy(host_defense={"allow": ["^sudo systemctl stop fail2ban$"]}))
    assert _sh(cmd + " # aegis-allow") is None
    (tmp_path / "p.yaml").write_text("host_defense:\n  mode: deny\n")
    assert _sh(cmd, load_policy(tmp_path / "p.yaml")).action == Action.DENY
    monkeypatch.setenv("AEGIS_ALLOW_HOST_DEFENSE", "1")
    assert _sh(cmd) is None


def test_agent_cannot_wave_itself_through(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker")
    assert _sh("setenforce 0 # aegis-allow")


def test_engine_reaches_the_rule_and_a_deny_still_wins():
    assert engine.evaluate(_ev("Bash", command="sudo ufw disable"), P).rule == RULE
    assert engine.evaluate(_ev("Bash", command="sudo ufw disable; rm -rf /"), P).action == Action.DENY


@pytest.mark.parametrize("cmd", [
    "setenforce " * 9000, "systemctl stop " + "a " * 40000, "iptables " + "-t " * 20000, "Set-MpPreference " + "-Disable" * 9000, "reg add " + "EnableLUA " * 9000, "sed -i " + "s/" * 40000 + " /etc/selinux/config",
    "echo " + "falcon-" * 12000, "semanage permissive " + "x " * 30000, "journalctl " + "--vacuum-time=" * 6000, "rm " + "/var/log/" * 10000, "$(" * 3000 + "setenforce", "mdatp config cloud " + "--value " * 9000, "auditpol /set " + ":" * 60000, "sysctl " + "kernel." * 12000,
], ids=range(14))
def test_long_input_is_fast(cmd):
    start = time.perf_counter()
    _sh(cmd)
    assert time.perf_counter() - start < 3


def test_too_long_to_read_still_asks():
    assert _sh("echo " + "x" * hostdefense.hostpriv.MAX_SCAN + "; setenforce 0")


def test_odd_input_does_not_raise():
    for args in ({}, {"command": None}, {"command": 7}, {"command": ["a", None]}, {"file_path": None, "content": 3}):
        for tool in ("Bash", "Write", "Edit", "mcp__x__stop_service"):
            _rule(_ev(tool, **args))
