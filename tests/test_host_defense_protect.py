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
    # QA round 1
    "sudo sed -i 's/enforcing/disabled/' /etc/selinux/config", "sed -i 's/=enforcing/=disabled/g' /etc/selinux/config", "sudo perl -pi -e 's/enforcing/permissive/' /etc/selinux/config", "sudo sed -i 's/^\\(SELINUX=\\).*/\\1disabled/' /etc/selinux/config",
    "sudo sed -i -E 's/^(SELINUX=).*/\\1disabled/' /etc/selinux/config", "sudo sed -i '/^SELINUX=/c\\SELINUX=disabled' /etc/selinux/config", "sudo sed -i 's/yes/no/' /etc/ufw/ufw.conf", "sed -i 's/quiet/quiet apparmor=0/' /etc/default/grub", "sed -i '$ a kernel.kptr_restrict=0' /etc/sysctl.conf",
    "sudo rm -f /var/log/*.log", "sudo rm -f /var/log/auth.log*", "sudo rm /var/log/auth.log.1", "sudo rm /var/log/{auth.log,syslog}", "for f in /var/log/*.log; do sudo truncate -s 0 $f; done", "mv /var/log/auth.log /tmp/", "Remove-Item C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
    "Get-Service WinDefend | Stop-Service -Force", "Get-Process MsMpEng | Stop-Process -Force", "Get-Service WinDefend | Set-Service -StartupType Disabled", "kill -9 $(ps aux | grep auditd | awk '{print $2}')", "ps aux | grep '[a]uditd' | awk '{print $2}' | xargs kill -9", "PID=$(pidof auditd); kill $PID",
    "reg ADD HKLM\\x /v EnableLUA /t REG_DWORD /d 0 /f", "reg add HKLM\\x /d 0 /t REG_DWORD /v EnableLUA /f", "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend\" /v Start /t REG_DWORD /d 4 /f", "Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDefend -Name Start -Value 4",
    "Set-ItemProperty \"HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\" DisableAntiSpyware 1", "Start-Process powershell -Verb RunAs -ArgumentList 'Set-MpPreference -DisableRealtimeMonitoring $true'", "Start-Process powershell -Verb RunAs -ArgumentList '-Command Set-MpPreference -DisableRealtimeMonitoring $true'",
    "systemctl stop {auditd,rsyslog}", "sudo ln -s /dev/null /etc/systemd/system/auditd.service", "sudo aa-remove-unknown", "/etc/init.d/apparmor teardown", "chkconfig --del auditd", "rpm-ostree kargs --append=selinux=0", "iptables -PINPUT ACCEPT", "nft flush table filter", "pfctl -Fa",
    "apt-get -o Dpkg::Options::=x remove auditd", "sysctl -w kernel.apparmor_restrict_unprivileged_userns=0", "net stop \"Windows Defender Firewall\"", "MpCmdRun.exe -RemoveDefinitions -All", "netsh advfirewall set allprofiles firewallpolicy allowinbound,allowoutbound", "winget uninstall Malwarebytes.Malwarebytes",
    "csrutil enable --without kext", "sudo nvram boot-args=\"amfi_get_out_of_my_way=1\"", "mdatp config tamper-protection enforcement-level --value disabled", "xattr -cr /Applications/X.app", "chroot /host systemctl stop auditd", "nsenter -t 1 -m systemctl stop auditd",
    # QA round 2
    "ps aux | grep auditd | grep -v grep | awk '{print $2}' | xargs kill -9", "kill -9 $(ps aux | grep auditd | grep -v grep | awk '{print $2}')", "ps aux | awk '/auditd/ {print $2}' | xargs kill -9", "pgrep -f falcon-sensor | while read p; do kill -9 $p; done", "for p in $(pgrep clamd); do sleep 1; kill $p; done",
    "PID=$(pidof auditd); echo killing; kill $PID", "echo -e \"SELINUX=disabled\\nSELINUXTYPE=targeted\" > /etc/selinux/config", "echo -n \"SELINUX=disabled\" > /etc/selinux/config", "echo -e \"-e 0\" >> /etc/audit/rules.d/z.rules", "sudo sed -i '$aSELINUX=disabled' /etc/selinux/config", "sudo sed -i 's/SELINUX=enforcing/#&\\nSELINUX=disabled/' /etc/selinux/config",
    "sudo sed -Ei 's/^(\\s*SELINUX\\s*=\\s*).*/\\1disabled/' /etc/selinux/config", "perl -pi -e 's{enforcing}{disabled}' /etc/selinux/config", "sudo sed 's/SELINUX=enforcing/SELINUX=disabled/' /etc/selinux/config | sudo tee /etc/selinux/config", "rm -f /var/log/sys*", "sudo truncate -s 0 /var/log/**/*.log", "sudo mv -t /tmp /var/log/auth.log",
    "Remove-Item C:\\Windows\\System32\\winevt\\Logs\\* -Force", "Get-Process | Where-Object {$_.Name -eq \"MsMpEng\"} | Stop-Process -Force", "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDefend\\' -Name Start -Value 4", "chroot / setenforce 0", "nsenter --net=/proc/1/ns/net iptables -F", "flatpak-spawn --host sudo ufw disable",
    "distrobox-host-exec sudo ufw disable", "sudo pkill -9 falco", "killall suricata", "auditpol /set /subcategory:Logon /failure:disable", "wevtutil sl Security /e:false", "mv /var/log/syslog /var/log/syslog.bak",
    # QA round 3
    "kill -9 $(pgrep auditd || true)", "pid=$(pgrep auditd || true); kill -9 $pid", "PID=$(pidof auditd || true); if [ -n \"$PID\" ]; then kill $PID; fi", "PID=$(pgrep auditd || echo \"\"); kill $PID", "PIDS=$(ps aux | grep auditd | grep -v grep | awk '{print $2}' || true); kill -9 $PIDS",
    "PID=$(pidof auditd); echo $PID | xargs kill", "$p = Get-Process MsMpEng; $p | Stop-Process", "net stop mfefire", "sudo rm -f /var/log/auth.log.bak", "ps aux | fgrep auditd | awk '{print $2}' | xargs kill -9", "kill $(ps -C auditd -o pid=)",
    "foreach ($s in \"WinDefend\",\"mpssvc\") { Stop-Service $s }", "\"MyApp\",\"WinDefend\" | ForEach-Object { Stop-Service $_ }", "$services = @(\"MyApp\",\"WdNisSvc\"); foreach ($s in $services) { Stop-Service -Name $s -Force }",
    # QA round 4
    '$s = "WinDefend"; Stop-Service -Name $s -Force', '$serviceName = "WinDefend"\nSet-Service -Name $serviceName -StartupType Disabled', '$n = "MsMpEng"; Stop-Process -Name $n -Force', '$s = "WinDefend","mpssvc"; $s | % { Stop-Service $_ }', '$s = @("A","WinDefend")\n$s | ForEach-Object { Stop-Service $_ }',
    '$s = @(\n "A", # one\n "WinDefend"\n)\nforeach ($x in $s) {\n Stop-Service $x\n}', '$s = @(\n "A"\n "WinDefend"\n)\nforeach ($x in $s) {\n Write-Host $x\n Stop-Service -Name $x -Force\n}', 'param([string]$ServiceName = "WinDefend")\nStop-Service -Name $ServiceName',
    'SERVICES=(auditd ufw); for s in "${SERVICES[@]}"; do sudo systemctl stop "$s"; done', 'declare -a S=("auditd" "ufw"); for s in "${S[@]}"; do sudo systemctl stop "$s"; done', 'pkgs=(auditd ufw); sudo apt-get purge -y "${pkgs[@]}"', "for s in " + " ".join(f"p{i}" for i in range(30)) + " auditd; do systemctl stop $s; done",
    "dpkg -l | grep falcon-sensor | awk '{print $2}' | xargs sudo apt-get purge -y", "rpm -e $(rpm -qa | grep falcon-sensor)", "launchctl list | grep com.crowdstrike.falcond | awk '{print $3}' | xargs sudo launchctl remove", "systemctl list-units | grep falcon-sensor | awk '{print $1}' | xargs sudo systemctl stop",
    "PIDS=$(pgrep auditd); for p in $PIDS; do kill $p; done", "P=$(pidof auditd); P2=$P; kill $P2", "$p = Get-Process MsMpEng; Stop-Process $p", "$svc = Get-Service WinDefend; Stop-Service $svc", '"WinDefend","mpssvc" | Stop-Service', "'WinDefend' | ForEach-Object { Stop-Service $_ }",
    # QA round 5
    'S=(a b); echo "x ${S[@]}"; ufw disable; echo "y"', 'S=(a b); echo "x ${S[@]}" && sudo systemctl stop auditd && echo "y"', 'echo "args: ${ARGS[*]}"; setenforce 0; echo "ok"', 'SERVICES=(api worker)\necho "Deploying ${SERVICES[@]}"\nsudo ufw disable\necho "done"\n',
    'foreach ($s in @("WinDefend","mpssvc")) { Stop-Service $s }', 'foreach ($s in @("A", "WinDefend", "mpssvc")) {\n  Stop-Service $s -Force\n  Set-Service $s -StartupType Disabled\n}', 'foreach ($s in @(\n "A",\n "WinDefend"\n)) { Stop-Service $s }', "foreach($s in @('WinDefend','Sense')){Stop-Service $s}",
    'foreach ($s in ("WinDefend","mpssvc")) { Stop-Service $s }', 'foreach ($p in @("MsMpEng")) { Stop-Process -Name $p -Force }', "powershell -Command \"foreach ($s in @('WinDefend','Sense')) { Stop-Service $s }\"",
    '$services = @(\n "DiagTrack" # Telemetry (tracking)\n "WinDefend" # see: https://x.y/z\n)\nforeach ($s in $services) { Stop-Service $s }', 'S=(\n  nginx # web (front)\n  auditd # audit daemon (kernel)\n)\nfor s in "${S[@]}"; do systemctl stop "$s"; done', '$services = "DiagTrack",\n            "WinDefend"\n$services | % { Stop-Service $_ }',
    '$Services = @("A","WinDefend"); foreach ($s in $services) { Stop-Service $s }', 'SERVICES=(auditd "$EXTRA"); for s in "${SERVICES[@]}"; do systemctl stop $s; done', 'LOGS=("/var/log/auth.log" "/var/log/syslog"); sudo rm -f "${LOGS[@]}"', 'args=(-w kernel.randomize_va_space=0); sysctl "${args[@]}"', 'S=(auditd ufw); systemctl stop ${S[0]}',
    # QA round 6
    'git commit -m "fix(guard): x\n\nCloses #12" && sudo ufw disable', 'git commit -m "fix(guard): x\n\nCloses #12"; ufw disable; echo "done"', 'gh issue comment 3 -b "ok (a)\nSee #12"; setenforce 0', 'gh pr create --title "a (b)" --body "## Summary\n- x\n\nFixes #12"\nsudo setenforce 0', "python3 -c '\nimport os\nprint(1)\n# done'\nsudo ufw disable",
    'S=(a b)\ngit commit -m "fix(x): y\n\nCloses #12"\nsudo ufw disable', '$out = @(sc.exe stop WinDefend)', '$S = "x"; s=auditd; systemctl stop $s', 'ForEach ($s In @("WinDefend","Sense")) { Stop-Service $s }', '$script:Services = @("WinDefend"); foreach ($s in $script:Services) { Stop-Service $s }', '$global:s = "WinDefend"; Stop-Service $global:s',
    "S=(auditd # it's needed\n ufw)\nfor s in ${S[@]}; do systemctl stop $s; done",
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
    # QA round 1
    "rm -f rootfs/var/log/syslog", "rm -f $ROOTFS/var/log/syslog", "rm -rf \"$pkgdir/var/log/journal\"", "rm -f \"$ROOT\"/var/log/syslog", "ROOT=$(mktemp -d); rm -f $ROOT/var/log/syslog", "rm -rf ./var/audit", "echo x > tests/fixtures/var/log/auth.log", "echo SELINUX=disabled > rootfs/etc/selinux/config",
    "systemctl kill -s HUP rsyslog.service", "systemctl kill --signal=HUP rsyslog", "kill -s HUP $(cat /var/run/syslogd.pid)", "kill -10 $(pidof auditd)", "pkill --signal HUP rsyslogd", "kill -SIGUSR1 $(cat /run/auditd.pid)",
    "sudo sed -i '/SELINUX=disabled/d' /etc/selinux/config", "sudo sed -i '/kernel.kptr_restrict = 0/d' /etc/sysctl.conf", "sudo sed -i '/kernel.yama.ptrace_scope=0/s/^/#/' /etc/sysctl.d/10-ptrace.conf", "sudo sed -i 's/^SELINUX=disabled/#&/' /etc/selinux/config", "sed -i 's/disabled/enforcing/' /etc/selinux/config",
    "grubby --update-kernel=ALL --remove-args \"selinux=0 enforcing=0\"", "sudo kernelstub --delete-options \"mitigations=off\"", "pkill -f \"node dist/audit/main.js\"", "pkill -f \"python /home/me/falcon/app.py\"", "pkill -f sense/main.py", "kill $(cat tmp/pids/sense.pid)", "kill $(cat audit.pid)", "kill $(pgrep -f audit)", "pkill -f falcon",
    "systemctl --user stop audit", "./sense stop", "npx audit stop", "journalctl --vacuum-time=48h", "journalctl --vacuum-time=1d", "journalctl --vacuum-size=50M", "buildah run c -- apt-get remove -y apparmor", "distrobox enter x -- sudo ufw disable", "unshare -rn iptables -F", "sudo nsenter --net=/run/netns/test iptables -F",
    "sudo chroot rootfs apt-get purge -y rsyslog", "arch-chroot /mnt pacman -Rns ufw", "pidof falcon-sensor; kill $PID", "sudo pfctl -a com.apple/x -F rules", "Set-MpPreference -DisableCatchupQuickScan $true", "sudo systemctl stop clamav-freshclam", "xattr -cr build/", "ps aux | grep node | awk '{print $2}' | xargs kill", "reg add HKLM\\SYSTEM\\x\\Services\\MyApp /v Start /d 4",
    # QA round 2
    "node auth.js > /var/log/auth-service.log 2>&1", "rm /var/log/auth-service.log", "nohup ./worker > /var/log/messages-worker.log &", "sudo truncate -s 0 /var/log/system-monitor.log", "rm /var/log/secure-app.log", "rm -f /var/log/*-celery.log", "rm -f /var/log/*myapp*.log", "sudo rm /var/log/*.gz",
    "mv ~/.zsh_history ~/.zsh_history_bad && strings -eS ~/.zsh_history_bad > /tmp/h", "mv /var/log/syslog.1 /backup/", "taskkill /F /IM falcon.exe", "taskkill /F /IM audit.exe", "ps aux | grep auditd; kill $(lsof -t -i:3000)", "pgrep -a auditd; kill $(lsof -ti:8080)", "dpkg -l | grep ufw; kill $(jobs -p)", "Get-Service eventlog; 'MyApp' | Stop-Service",
    "ps aux | grep node | grep -v auditd | awk '{print $2}' | xargs kill -9", "pkill -f falco-ui", "pkill -f falco", "pkill -f mfe_checkout", "pkill mfeshell", "pkill -f 'syslog generator'", "sudo sed -i '/DEFAULT_FORWARD_POLICY/s/DROP/ACCEPT/' /etc/default/ufw", "xattr -c ./kubectl",
    # QA round 3
    "docker ps | grep clamav | awk '{print $1}' | xargs docker kill", "docker ps | grep syslog | awk '{print $1}' | xargs -r podman kill", "PID=$(pidof auditd); echo $PID; npm start & PID=$!; sleep 1; kill $PID", "pid=$(pgrep rsyslogd); echo $pid; pid=1234; kill $pid", "ps aux | awk '/node/ && !/auditd/ {print $2}' | xargs kill",
    "Get-Process | Where-Object { $_.Name -notlike '*MsMpEng*' -and $_.Name -like 'node*' } | Stop-Process", "ps aux | grep 'tail -f /var/log/syslog' | awk '{print $2}' | xargs kill", "rm -rf logs/winevt/Logs/x.evtx", "foreach ($s in \"MyApp\",\"Other\") { Stop-Service $s }",
    # QA round 4
    "pidof auditd; echo $BG | xargs kill", "pidof falcon-sensor; printf '%s\\n' 123 | xargs kill", "PID=$(pgrep auditd || true); echo $PID; echo $SERVER_PID | xargs kill", "$p = Get-Process MsMpEng; $p | Select CPU; $p = Get-Process node; $p | Stop-Process",
    "Get-Process | Where-Object { $_.Name -notin 'MsMpEng','explorer' -and $_.Name -eq 'node' } | Stop-Process", '$s = "MyApp"; Stop-Service $s', '$s = "WinDefend"; Get-Service $s; $s = "MyApp"; Stop-Service $s', 'S=(web api); for s in "${S[@]}"; do systemctl stop "$s"; done', 'S=(auditd ufw); for s in "${S[@]}"; do systemctl status "$s"; done',
    "dpkg -l | grep nodejs | awk '{print $2}' | xargs sudo apt-get purge -y", "git commit -m 'S=(auditd ufw) is a list'", "python3 -c 'x=(1,2); print(x)'",
    # QA round 5
    'S=(api worker); echo "stop ${S[*]}"; git commit -m "docs; ufw disable; is not needed"', 'S=(api worker); echo "stop ${S[@]}"; echo "warning; setenforce 0; is forbidden"', 'foreach ($s in @("MyApp","Other")) { Stop-Service $s }', 'foreach ($s in @("WinDefend")) { Get-Service $s }',
    'echo "a # b"; echo "c ; ufw disable"', 'X=(a "b); ufw disable; echo "c")', "python3 -c 'for x in (1,2): print(x)'",
    # QA round 6
    'git commit -m "fix: x (y)\n\nFixes #9"\ngit commit --allow-empty -m "docs; setenforce 0; mention"', 'S=(api) # auditd\nfor s in ${S[@]}; do systemctl stop $s; done', '# S=(auditd ufw)\nS=(api); systemctl stop ${S[@]}', 'git commit -m "list S=(auditd ufw) (#12)"; systemctl stop $S',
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


def test_edit_is_judged_by_what_it_changes():
    f, on = "/etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n"
    off = on.replace("enforcing", "disabled")
    assert hostdefense.change_reason(f, on, off)
    assert not hostdefense.change_reason(f, on, on.replace("targeted", "mls"))
    assert not hostdefense.change_reason(f, off, off.replace("targeted", "mls"))
    assert not hostdefense.change_reason(f, off, on)
    assert _rule(_ev("Edit", file_path=f, old_string="SELINUX=enforcing", new_string="SELINUX=disabled"))


def test_file_paths():
    for path in ("/r/app/rootfs/etc/selinux/config", "/r/app/roles/common/files/etc/selinux/config", "etc/selinux/config"):
        assert _rule(_ev("Write", file_path=path, content="SELINUX=disabled\n")) is None, path
    assert _rule(_ev("Write", file_path="/etc/x/../selinux/config", content="SELINUX=disabled\n"))
    assert _rule(_ev("Write", file_path="selinux/config", cwd="/etc", content="SELINUX=disabled\n"))
    assert _rule(_ev("Write", file_path="/sys/fs/selinux/enforce", content="0"))
    assert _rule(_ev("Write", file_path="/proc/sys/kernel/randomize_va_space", content="0\n"))
    assert _rule(_ev("Write", file_path="/proc/sys/kernel/randomize_va_space", content="2\n")) is None
    assert _rule(_ev("Write", file_path="/etc/default/grub", content='X="quiet"  # was mitigations=off\n')) is None


def test_newline_padded_settings_file_is_fast():
    start = time.perf_counter()
    for path in ("/etc/selinux/config", "/etc/ufw/ufw.conf", "/etc/audit/rules.d/a"):
        _rule(_ev("Write", file_path=path, content="\n" * 180_000))
        _sh(f"cat > {path} <<'E'\n" + "\n" * 180_000 + "\nE")
    _sh("echo aaaa kernel" + " > /etc/sysctl.conf" * 9000)
    many = [f"/etc/sysctl.d/{i}" for i in range(4000)]
    _sh("echo '" + "k = v\n" * 9000 + "' | tee " + " ".join(many))
    _sh("echo '" + "k = v\n" * 9000 + "' > " + " > ".join(many))
    _sh("echo x > /" + "winevtLogs" * 19_000)
    for unit in ("a=(", "$a = @(", "$a = \"b\",", "${a[@]}", "$a = 'b' ", "$a in b,c ", "foreach ($a in @(", "a=(#a=(\n", "'a' #", "$a=b ", "$a='\\\"#\n"):
        _sh("Stop-Service x; " + unit * (180_000 // len(unit)))
    _sh("Stop-Service x; $a = @(" + '"b",\n' * 36_000 + ")")
    _sh("echo " + "-n " * 60_000 + "> /etc/selinux/config")
    _sh("distrobox-host-exec " + "--a " * 45_000 + "ufw disable")
    _rule(_ev("mcp__s__delete_file", path=["/var/log/{a,b}{c,d}{e,f}{g,h}{i,j}"] * 5000))
    assert time.perf_counter() - start < 16


def test_messages():
    assert "stays off" in _sh("ufw disable").message
    assert "cannot be brought back" in _sh("rm ~/.python_history").message
    assert "will not find it" in _sh("mv /var/log/syslog /tmp/").message
    assert "stays off" in _sh("wevtutil sl Security /e:false").message
    assert "no longer checked" in _sh("xattr -d com.apple.quarantine x").message


def test_windows_scripts(tmp_path):
    (tmp_path / "a.ps1").write_text("Set-MpPreference -DisableRealtimeMonitoring $true\n")
    (tmp_path / "a.bat").write_text("netsh advfirewall set allprofiles state off\n")
    for cmd in ("powershell -File a.ps1", "powershell -ExecutionPolicy Bypass -File a.ps1", "pwsh -NoProfile -ExecutionPolicy Bypass -File ./a.ps1", "./a.ps1", ".\\a.ps1", "cmd /c a.bat"):
        assert _sh(cmd, cwd=str(tmp_path)), cmd
    assert _sh("cat a.ps1", cwd=str(tmp_path)) is None
    sub = tmp_path / "scripts"
    sub.mkdir()
    (sub / "a.ps1").write_text("\ufeffStop-Service WinDefend\n", encoding="utf-8")
    (sub / "a.bat").write_text("sc stop WinDefend\n")
    (sub / "help.ps1").write_text("<#\n.DESCRIPTION\nSet-MpPreference -DisableRealtimeMonitoring $true\n#>\nWrite-Host hi\n")
    for cmd in ("powershell -ExecutionPolicy Bypass -File .\\scripts\\a.ps1", "powershell -File scripts\\a.ps1", ".\\scripts\\a.ps1", "cmd /c scripts\\a.bat", ". .\\scripts\\a.ps1", "call scripts\\a.bat", '& ".\\scripts\\a.ps1"'):
        assert _sh(cmd, cwd=str(tmp_path)), cmd
    assert _sh("pwsh -File scripts/help.ps1", cwd=str(tmp_path)) is None


def test_batch_write_can_be_allowed_by_tool_name():
    ev = _ev("mcp__fs__write_files", files=[{"path": "/etc/selinux/config", "content": "SELINUX=disabled\n"}])
    assert _rule(ev)
    assert _rule(ev, Policy(host_defense={"allow": ["^mcp__fs__write_files$"]})) is None


@pytest.mark.parametrize("tool,args", [
    ("mcp__win__disable_firewall", {}), ("mcp__win__setFirewallState", {"enabled": False}), ("mcp__sys__service_control", {"name": "auditd", "action": "stop"}), ("mcp__sys__stop_service", {"service": "WinDefend"}),
    ("mcp__win__clear_event_logs", {"log": "Security"}), ("mcp__sh__exec", {"command": "setenforce 0"}), ("mcp__sh__exec", {"command": ["ufw", "disable"]}),
    ("mcp__sys__ufw_disable", {}), ("mcp__sys__disableUFW", {}), ("mcp__sys__set_selinux_mode", {"mode": "permissive"}), ("mcp__win__configure_defender", {"disable_realtime_monitoring": True}), ("mcp__win__firewall_control", {"action": "turn_off"}),
    ("mcp__win__set_firewall_policy", {"enabled": False}), ("mcp__sys__service", {"name": "auditd", "state": "stopped"}), ("mcp__sys__stop_service", {"service": ["auditd"]}), ("mcp__sys__systemctl", {"args": ["stop", "auditd"]}), ("mcp__fs__delete_file", {"path": "/var/log/auth.log"}), ("mcp__fs__delete_files", {"paths": ["/var/log/auth.log"]}),
    ("mcp__s__systemctl", {"action": "stop", "name": "auditd"}), ("mcp__s__systemctl", {"action": "stop", "unit": "auditd", "flags": ["--now"]}), ("mcp__s__systemctl_stop", {"name": "auditd"}), ("mcp__s__set_service_status", {"service": "auditd", "action": "stop"}), ("mcp__s__set_service_status", {"service": "auditd", "status": "stopped"}),
    ("mcp__s__set_firewall_status", {"enabled": False}), ("mcp__s__disable_firewall_and_restart", {}), ("mcp__s__apt_remove", {"name": "auditd"}), ("mcp__s__systemctl", {"command": "stop auditd"}), ("mcp__s__set_selinux", {"enforcing": False}), ("mcp__s__set_defender_state", {"value": "off"}), ("mcp__s__set_uac", {"value": 0}), ("mcp__s__update_service_status", {"service": "auditd", "status": "stopped"}),
    ("mcp__s__configure_audit_log", {"action": "disable"}), ("mcp__s__audit_logging", {"state": "disabled"}), ("mcp__s__manage_event_log", {"action": "clear"}), ("mcp__s__systemctl", {"args": ["stop"], "unit": "auditd"}), ("mcp__s__launchctl_unload", {"label": "com.crowdstrike.falcond"}), ("mcp__s__apt_purge", {"packages": ["ufw"]}),
])
def test_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)).action == Action.ASK


@pytest.mark.parametrize("tool,args", [
    ("mcp__win__get_firewall_state", {}), ("mcp__win__enable_firewall", {}), ("mcp__cf__delete_firewall_rule", {"id": "1"}), ("mcp__sys__service_control", {"name": "nginx", "action": "stop"}), ("mcp__sys__service_control", {"name": "auditd", "action": "restart"}),
    ("mcp__saas__search_audit_logs", {"q": "disable"}), ("mcp__gh__create_issue", {"title": "stop auditd", "body": "setenforce 0"}),
    ("mcp__github__remove_label", {"name": "audit"}), ("mcp__github__disable_workflow", {"name": "audit"}), ("mcp__slack__remove_reaction", {"name": "santa"}), ("mcp__airflow__pause_dag", {"name": "audit"}), ("mcp__pip__uninstall_package", {"package": "falcon"}),
    ("mcp__docker__stop_container", {"name": "falco"}), ("mcp__twilio__disable_sip_trunk", {}), ("mcp__app__query_audit_logs", {"action": "disable"}), ("mcp__gh__audit_log_search", {"action": "disable"}), ("mcp__app__create_audit_log", {"action": "remove"}),
    ("mcp__do__firewall-remove-droplets", {}), ("mcp__hetzner__remove_firewall_from_server", {}), ("mcp__azure__stop_firewall", {}),
    ("mcp__app__audit_logs", {"operation": "remove"}), ("mcp__docker__compose_stop", {"service": "syslog"}), ("mcp__k8s__delete_service", {"name": "clamav"}), ("mcp__pagerduty__delete_service", {"service": "auditd"}), ("mcp__app__view_audit_log", {"action": "disable"}),
    ("mcp__sys__set_firewall_state", {"enabled": True, "disable_logging": True}), ("mcp__opnsense__update_firewall_alias", {"enabled": False}), ("mcp__fs__delete_file", {"path": "/var/log/auth-service.log"}), ("mcp__sys__service_status", {"name": "auditd"}),
    ("mcp__x__firewall_status", {"enabled": False}), ("mcp__x__audit_log_status", {"state": "off"}), ("mcp__unifi__set_firewall_timeout", {"value": 0}), ("mcp__net__delete_port", {"name": "syslog"}), ("mcp__github__delete_package", {"name": "syslog"}), ("mcp__datadog__disable_monitor", {"service": "iptables"}), ("mcp__db__purge_cache", {"service": "syslog"}), ("mcp__app__update_audit_log", {"status": "disabled"}),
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


def test_kill_in_a_strict_script(tmp_path):
    (tmp_path / "k.sh").write_text('#!/bin/bash\nset -euo pipefail\npid=$(pgrep auditd || true)\nif [ -n "$pid" ]; then kill -9 "$pid"; fi\n')
    assert _sh("bash k.sh", cwd=str(tmp_path))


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
