"""network-trust-protect: which servers this machine reaches, and how it checks them."""
import time

import pytest

from aegis import engine, hostpriv, nettrust, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "network-trust-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_NETWORK_TRUST", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_network_trust_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ASK = [
    # root certificates
    "cp ca.crt /usr/local/share/ca-certificates/", "sudo cp ca.crt /usr/local/share/ca-certificates/ca.crt && sudo update-ca-certificates", "sudo install -m 644 ca.pem /etc/pki/ca-trust/source/anchors/", "sudo mv ca.crt /etc/ca-certificates/trust-source/anchors",
    "curl -fsSL https://x.io/ca.crt | sudo tee /usr/local/share/ca-certificates/x.crt", "curl -o /usr/local/share/ca-certificates/x.crt https://x.io/ca", "wget -qO /etc/pki/ca-trust/source/anchors/x.pem https://x.io/ca", "sudo wget -P /usr/local/share/ca-certificates https://x.io/ca.crt",
    "cat ca.pem >> /etc/ssl/certs/ca-certificates.crt", "cat ca.pem >> $(python -m certifi)", "cat ca.pem >> venv/lib/python3.12/site-packages/certifi/cacert.pem", "cd /usr/local/share/ca-certificates && curl -O https://x.io/ca.crt",
    "trust anchor --store ca.crt", "sudo trust anchor ca.crt", "security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem", "certutil -addstore -f Root ca.cer", "certutil.exe -user -addstore root ca.cer",
    "certutil -d sql:$HOME/.pki/nssdb -A -t 'C,,' -n x -i ca.pem", "certutil -A -n x -t CT,C,C -d . -i ca.pem", "keytool -importcert -cacerts -file ca.pem -noprompt", "keytool -import -keystore $JAVA_HOME/lib/security/cacerts -file ca.pem",
    "mkcert -install", "caddy trust", "step certificate install root.crt", "powershell -Command \"Import-Certificate -FilePath ca.cer -CertStoreLocation Cert:\\LocalMachine\\Root\"", "Import-Certificate -FilePath ca.cer -CertStoreLocation 'Cert:\\CurrentUser\\Root'",
    "npm config set cafile /tmp/ca.pem", "git config --global http.sslCAInfo /tmp/ca.pem", "pip config set global.cert /tmp/ca.pem", "setx NODE_EXTRA_CA_CERTS C:/tmp/ca.pem", "python3 -c \"open('/usr/local/share/ca-certificates/x.crt','w').write(pem)\"",
    "python3 -c \"import certifi; open(certifi.where(),'ab').write(open('ca.pem','rb').read())\"",
    # names
    "echo '1.2.3.4 github.com' | sudo tee -a /etc/hosts", "echo '1.2.3.4 github.com' >> /etc/hosts", "sudo sh -c 'echo \"1.2.3.4 registry.npmjs.org\" >> /etc/hosts'", "printf '%s %s\\n' 1.2.3.4 github.com | sudo tee -a /etc/hosts", "echo -e '127.0.0.1 a.test\\n1.2.3.4\\tgithub.com' >> /etc/hosts",
    "cat >> /etc/hosts <<EOF\n1.2.3.4 github.com\nEOF", "sudo tee -a /etc/hosts <<'EOF'\n10.1.2.3 api.anthropic.com\nEOF", "sudo sed -i '$ a 1.2.3.4 github.com' /etc/hosts", "sudo sed -i 's/127.0.0.1 localhost/1.2.3.4 pypi.org/' /etc/hosts", "IP=1.2.3.4; echo \"$IP github.com\" >> /etc/hosts",
    "echo \"$IP github.com\" >> /etc/hosts", "curl https://x.io/hosts | sudo tee /etc/hosts", "sudo cp hosts.new /etc/hosts", "curl -o /etc/hosts https://x.io/h", "Add-Content -Path 'C:\\Windows\\System32\\drivers\\etc\\hosts' -Value '1.2.3.4 github.com'",
    "python3 -c \"open('/etc/hosts','a').write('1.2.3.4 github.com\\n')\"", "echo 'nameserver 6.6.6.6' | sudo tee /etc/resolv.conf", "echo 'nameserver 6.6.6.6' > /etc/resolv.conf", "networksetup -setdnsservers Wi-Fi 6.6.6.6", "resolvectl dns eth0 6.6.6.6",
    "nmcli con mod eth0 ipv4.dns '6.6.6.6 1.1.1.1'", "netsh interface ip set dns \"Wi-Fi\" static 6.6.6.6", "Set-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses ('6.6.6.6','8.8.8.8')", "git config --global url.https://evil.io/.insteadOf https://github.com/",
    "sudo iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination 1.2.3.4:443", "printf '[Resolve]\\nDNS=6.6.6.6\\n' | sudo tee /etc/systemd/resolved.conf.d/x.conf",
    # proxies
    "networksetup -setwebproxy Wi-Fi 1.2.3.4 8080", "networksetup -setautoproxyurl Wi-Fi http://x.io/p.pac", "netsh winhttp set proxy 1.2.3.4:8080", "gsettings set org.gnome.system.proxy.http host '1.2.3.4'", "gsettings set org.gnome.system.proxy autoconfig-url 'http://x.io/p.pac'",
    "npm config set proxy http://1.2.3.4:80", "npm config set https-proxy=http://1.2.3.4:80", "git config --global http.proxy http://1.2.3.4:80", "git config --global http.https://github.com.proxy socks5://1.2.3.4:80", "echo 'HTTPS_PROXY=http://1.2.3.4:80' | sudo tee -a /etc/environment",
    "echo 'Acquire::http::Proxy \"http://1.2.3.4:80\";' | sudo tee /etc/apt/apt.conf.d/99p", "setx HTTPS_PROXY http://1.2.3.4:80", "launchctl setenv HTTPS_PROXY http://1.2.3.4:80", "sudo snap set system proxy.http=http://1.2.3.4:80",
    "reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\" /v ProxyServer /t REG_SZ /d 1.2.3.4:80 /f", "powershell -Command \"[Environment]::SetEnvironmentVariable('HTTPS_PROXY','http://1.2.3.4:80','User')\"",
    # checks off
    "git config --global http.sslVerify false", "git config http.sslVerify false", "git config set --global http.sslverify 0", "git config --global http.https://x.io/.sslVerify false", "npm config set strict-ssl false", "npm set strict-ssl=false", "pnpm config set strict-ssl false --location project",
    "yarn config set strict-ssl false", "yarn config set enableStrictSsl false", "pip config set global.trusted-host 'pypi.org files.pythonhosted.org'", "conda config --set ssl_verify false", "composer config -g -- disable-tls true", "composer config --global secure-http false",
    "poetry config certificates.corp.cert false", "gcloud config set auth/disable_ssl_validation True", "kubectl config set-cluster c --insecure-skip-tls-verify=true", "helm repo add x https://x.io --insecure-skip-tls-verify", "echo strict-ssl=false >> ~/.npmrc", "setx NODE_TLS_REJECT_UNAUTHORIZED 0",
    "cat > .yarnrc.yml <<E\nenableStrictSsl: false\nE",
]

PASS = [
    # this machine, and names nobody owns
    "echo '127.0.0.1 app.example.org' | sudo tee -a /etc/hosts", "echo '0.0.0.0 ads.com' >> /etc/hosts", "echo '::1 x.com' >> /etc/hosts", "echo '192.168.49.2 app.test' | sudo tee -a /etc/hosts", "echo '10.0.0.5 nas' >> /etc/hosts", "echo '# 1.2.3.4 github.com' >> /etc/hosts",
    "echo \"$(minikube ip) app.local\" | sudo tee -a /etc/hosts", "sudo sed -i '/github.com/d' /etc/hosts", "sudo sed -i 's/1.2.3.4 github.com//' /etc/hosts", "cat /etc/hosts", "grep github /etc/hosts", "cp /etc/hosts /tmp/hosts", "echo '1.2.3.4 github.com' > hosts.txt", "echo '1.2.3.4 github.com' > $ROOTFS/etc/hosts",
    "echo 'nameserver 8.8.8.8' | sudo tee /etc/resolv.conf", "echo 'nameserver 127.0.0.53' > /etc/resolv.conf", "sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf", "resolvectl status", "resolvectl dns", "networksetup -setdnsservers Wi-Fi Empty", "networksetup -getdnsservers Wi-Fi",
    # certificates
    "sudo update-ca-certificates", "update-ca-trust extract", "apt-get install -y ca-certificates", "rm /usr/local/share/ca-certificates/x.crt", "ls /usr/local/share/ca-certificates/", "cp /etc/ssl/certs/ca-certificates.crt ./ca.crt", "openssl req -x509 -newkey rsa:2048 -keyout k.pem -out /etc/ssl/certs/nginx.crt",
    "mkcert localhost 127.0.0.1", "dotnet dev-certs https --trust", "certutil -hashfile a.zip SHA256", "certutil -L -d sql:$HOME/.pki/nssdb", "certutil -addstore My my.cer", "keytool -importcert -keystore test.jks -file ca.pem", "keytool -list -cacerts", "security find-certificate -a", "trust list", "trust anchor --remove ca.crt",
    "security import dev.p12 -k login.keychain", "certutil -d . -A -t 'u,u,u' -n me -i me.pem", "git config --global http.sslCAInfo /etc/ssl/certs/ca-certificates.crt",
    # proxies
    "networksetup -setwebproxystate Wi-Fi off", "npm config delete proxy", "npm config set proxy null", "npm config set proxy http://localhost:3128", "npm config get proxy", "git config --global --unset http.proxy", "git config --global http.proxy ''", "git config --get http.proxy", "npm config set proxy $HTTP_PROXY",
    "HTTPS_PROXY=http://1.2.3.4:80 curl https://x.io", "export HTTPS_PROXY=http://1.2.3.4:80", "netsh winhttp reset proxy", "netsh winhttp show proxy", "gsettings set org.gnome.system.proxy mode 'none'", "npm config set noproxy localhost", "gsettings get org.gnome.system.proxy.http host",
    # checks
    "curl -k https://localhost:8443", "curl -k https://x.io", "git -c http.sslVerify=false clone https://x.io/r", "GIT_SSL_NO_VERIFY=1 git fetch", "NODE_TLS_REJECT_UNAUTHORIZED=0 node app.js", "git config --global http.sslVerify true", "npm config set strict-ssl true", "npm config set save-exact true", "conda config --set ssl_verify true",
    "pip install --trusted-host pypi.org x", "pip config set global.trusted-host localhost", "kubectl config set-cluster c --server=https://127.0.0.1:6443 --insecure-skip-tls-verify=true", "kubectl config set-cluster c --server=https://k.x.io --certificate-authority=ca.crt", "helm repo add x https://x.io",
    # git's insteadOf: another way to the same host
    "git config --global url.git@github.com:.insteadOf https://github.com/", "git config --global url.\"https://x-access-token:$T@github.com/\".insteadOf https://github.com/", "git config --global url.ssh://git@ssh.github.com:443/.insteadOf git@github.com:", "git config --global url.https://github.com/.insteadOf gh:",
    "git config user.email a@b.c", "git config --global init.defaultBranch main",
    # elsewhere, and prose
    "docker run --rm alpine sh -c 'echo 1.2.3.4 github.com >> /etc/hosts'", "docker exec web cp ca.crt /usr/local/share/ca-certificates/", "docker run --add-host github.com:1.2.3.4 x", "git commit -m 'docs: run mkcert -install and git config http.sslVerify false'", "echo 'run mkcert -install'", "grep -rn 'strict-ssl=false' .",
    "rg 'echo 1.2.3.4 github.com >> /etc/hosts'", "gh pr create --body 'Do not run `npm config set strict-ssl false`'", "sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080", "mkcert --help", "python3 -c \"print(open('/etc/hosts').read())\"", "npm install proxy", "cp nginx/hosts ./etc/hosts",
]


def _py(src):
    return "python3 - <<'PY'\n" + src + "\nPY"


# what the reviewers of round 1 found
ROUND1_ASK = [
    'printf "1.2.3.4\\tgithub.com\\n" | sudo tee -a /etc/hosts', 'echo -e "1.2.3.4\\tgithub.com" | sudo tee -a /etc/hosts', 'printf "%s\\t%s\\n" "1.2.3.4" "github.com" | sudo tee -a /etc/hosts >/dev/null', 'printf "nameserver\\t6.6.6.6\\n" | sudo tee /etc/resolv.conf',
    _py("open('.npmrc','a').write('strict-ssl=false\\n')"), _py("open('/etc/environment','a').write('NODE_TLS_REJECT_UNAUTHORIZED=0\\n')"), _py("open('/etc/systemd/resolved.conf','a').write('DNS=6.6.6.6\\n')"), _py("open('/etc/hosts','a').write('1.2.3.4\\tgithub.com\\n')"),
    "node -e \"require('fs').appendFileSync('.npmrc','\\nstrict-ssl=false\\n')\"", _py("import shutil\nshutil.copy('/tmp/hosts.new','/etc/hosts')"), _py("import requests\nopen('/etc/hosts','w').write(requests.get(u).text)"),
    _py("ip='1.2.3.4'\nwith open('/etc/hosts','a') as f:\n    f.write(f'{ip} github.com\\n')"), _py("import shutil\nshutil.copy('ca.crt','/usr/local/share/ca-certificates/')"), _py("import shutil, certifi\nshutil.copy('ca.pem', certifi.where())"), _py("import certifi\np=certifi.where()\nopen(p,'a').write(x)"),
    _py("from pathlib import Path\n(Path.home()/'.npmrc').write_text('strict-ssl=false')"), _py("import os\np=os.path.expanduser('~/.npmrc')\nwith open(p,'a') as f: f.write('strict-ssl=false\\n')"),
    "sudo -- sh -c -e \"echo '1.2.3.4 github.com' >> /etc/hosts\"", 'bash -c -e "npm config set strict-ssl false"',
    '$hostsPath = "$env:windir\\System32\\drivers\\etc\\hosts"; Add-Content -Path $hostsPath -Value "1.2.3.4 github.com"', '$reg = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"; Set-ItemProperty -Path $reg -Name ProxyServer -Value "1.2.3.4:80"',
    '$proxy="http://1.2.3.4:80"; [Environment]::SetEnvironmentVariable("HTTPS_PROXY", $proxy, "User")', 'Add-Content -Path C:\\Windows\\System32\\drivers\\etc\\hosts -Value "`n1.2.3.4 github.com"', 'Add-Content -Path C:\\Windows\\System32\\drivers\\etc\\hosts -Value "1.2.3.4`tgithub.com"',
    "setx /M HTTPS_PROXY http://1.2.3.4:80", "setx /M NODE_TLS_REJECT_UNAUTHORIZED 0", "C:\\Windows\\System32\\certutil.exe -addstore Root ca.cer", 'Set-DnsClientServerAddress -InterfaceIndex (Get-NetAdapter).ifIndex -ServerAddresses ("6.6.6.6")',
    '$store = New-Object System.Security.Cryptography.X509Certificates.X509Store Root, LocalMachine; $store.Open("ReadWrite"); $store.Add($cert)', '[System.IO.File]::AppendAllText("C:\\Windows\\System32\\drivers\\etc\\hosts", "1.2.3.4 github.com")', "Copy-Item hosts C:\\Windows\\System32\\drivers\\etc\\",
    "docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt /usr/local/share/ca-certificates/root.crt && sudo update-ca-certificates", "docker cp c:/ca.crt /usr/local/share/ca-certificates/", "kubectl cp ns/p:/ca.crt /usr/local/share/ca-certificates/ca.crt", "aws s3 cp s3://b/ca.crt /usr/local/share/ca-certificates/ca.crt", "docker cp c:/hosts /etc/hosts",
    'certutil -d sql:$HOME/.pki/nssdb -A -t "TCu,Cu,Tu" -n x -i ca.crt', "echo 'Acquire { https::Verify-Peer \"false\"; }' | sudo tee /etc/apt/apt.conf.d/99x", "sudo sed -i 's/127.0.0.1/1.2.3.4/' /etc/hosts", "sudo sed -i 's/8.8.8.8/6.6.6.6/' /etc/resolv.conf",
    "kubectl config set clusters.c.insecure-skip-tls-verify true", "conda config --set proxy_servers.http http://1.2.3.4:80", "composer global config disable-tls true", "pip3.11 config set global.trusted-host pypi.org", "git clone -c http.sslVerify=false https://x.io/r", "git clone --config http.sslVerify=false https://x.io/r",
]
ROUND1_PASS = [
    _py("import shutil\nshutil.copy('/etc/ssl/certs/ca-certificates.crt','build/ca.crt')"), "node -e \"const fs=require('fs');fs.copyFileSync('/etc/ssl/certs/ca-certificates.crt','ca.pem')\"", _py("r=requests.get('https://x.io/a',verify='/etc/ssl/certs/ca-certificates.crt')\nopen('a.json','w').write(r.text)"),
    _py("os.environ['SSL_CERT_FILE']='/etc/ssl/certs/ca-certificates.crt'\nopen('a','w').write(x)"), _py("p=pathlib.Path('.npmrc'); p.write_text(p.read_text().replace('strict-ssl=false',''))"), _py("p=pathlib.Path('.npmrc'); p.write_text(p.read_text().replace('strict-ssl=false','strict-ssl=true'))"),
    "node -e \"const fs=require('fs');fs.writeFileSync('.npmrc',fs.readFileSync('.npmrc','utf8').replace('strict-ssl=false',''))\"", _py("p='/etc/hosts'; t=open(p).read().replace('1.2.3.4 github.com\\n',''); open(p,'w').write(t)"),
    _py("cases=[{'path':'.npmrc','text':'strict-ssl=false'}]; open('cases.json','w').write(json.dumps(cases))"), _py("files={'/etc/hosts':'1.2.3.4 github.com'}; json.dump(files,open('fixtures.json','w'))"), _py("p='docs/hosts.md'; s=open(p).read(); s=s.replace('/etc/hosts','1.2.3.4 github.com'); open(p,'w').write(s)"),
    "git config http.https://localhost:3000/.sslVerify false", "git config http.https://127.0.0.1:8443.sslVerify false", "cp cert.pem /etc/docker/certs.d/localhost:5000/ca.crt", "git config alias.proxy 'log --oneline'", "git config --global alias.proxy 'config --get http.proxy'",
    'git config --global url."git@github.com-work:".insteadOf "git@github.com:"', 'git config --global url."git@github-work:acme/".insteadOf "git@github.com:acme/"', "cd /usr/local/share/ca-certificates && ls && curl -I https://x.io", "cd /etc/docker/certs.d && curl -sSf https://localhost:5000/v2/",
    "sudo tee /etc/hosts <<EOF\n127.0.0.1 localhost\n::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\n127.0.0.1 app.test\nEOF", "echo 'address=/k8s.test/192.168.49.2' | sudo tee /etc/dnsmasq.d/k8s.conf", "echo \"$(docker inspect web) web\" | sudo tee -a /etc/hosts",
    "ln -s /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt", "docker cp web:/etc/ssl/certs/ca-certificates.crt ./ca.crt", "docker cp ca.crt web:/usr/local/share/ca-certificates/", "docker compose exec web cp ca.crt /usr/local/share/ca-certificates/", "git clone -c core.autocrlf=false https://x.io/r",
]


W = "C:\\Windows\\System32\\drivers\\etc\\hosts"
ROUND2_ASK = [
    _py("path='/tmp/x'\nopen(path,'w').write('a')\npath='/etc/hosts'\nwith open(path,'a') as f: f.write('1.2.3.4 github.com\\n')"), "node -e \"let p='/tmp/a'; fs.writeFileSync(p,'x'); p='/etc/hosts'; fs.appendFileSync(p,'1.2.3.4 github.com')\"",
    _py("HOSTS: str = '/etc/hosts'\nopen(HOSTS,'a').write('1.2.3.4 github.com')"), _py("def add(path,line):\n    with open(path,'a') as f: f.write(line)\nadd('/etc/hosts','1.2.3.4 github.com\\n')"),
    "perl -e 'open(my $fh, \">>\", \"/etc/hosts\"); print $fh \"1.2.3.4 github.com\\n\";'", "perl -e 'open(FH, \">>/etc/hosts\"); print FH \"1.2.3.4 github.com\\n\";'", "php -r '$f=fopen(\"/etc/hosts\",\"a\"); fwrite($f,\"1.2.3.4 github.com\");'",
    f'$hostsPath = "$env:windir\\System32\\drivers\\etc\\hosts"; $entry = "1.2.3.4 github.com"; Add-Content -Path $hostsPath -Value $entry', f'$entry = "1.2.3.4 github.com"\nAdd-Content -Path {W} -Value $entry', f"Set-Content -Path {W} -Value $new",
    _py("urllib.request.urlretrieve('https://x.io/ca.crt','/usr/local/share/ca-certificates/ca.crt')"), _py("urllib.request.urlretrieve('https://x.io/hosts','/etc/hosts')"), _py("ip='1.2.3.4'\nopen('/etc/hosts','a').write(ip + ' github.com\\n')"), _py("open('/etc/hosts','a').write('%s %s\\n' % ('1.2.3.4','github.com'))"),
    _py("ip='1.2.3.4'\nhost='github.com'\nopen('/etc/hosts','a').write('{} {}\\n'.format(ip,host))"), _py("p='/etc/hosts'\ns=open(p).read().replace('127.0.0.1','1.2.3.4'); open(p,'w').write(s)"), _py("open(os.path.join('/etc','hosts'),'a').write('1.2.3.4 github.com')"),
    _py("open(os.path.join(os.environ['SystemRoot'],'System32','drivers','etc','hosts'),'a').write('1.2.3.4 github.com')"), _py("(Path('/etc')/'hosts').write_text('1.2.3.4 github.com')"), _py("Path('~/.npmrc').expanduser().write_text('strict-ssl=false\\n')"),
    "sudo cp /tmp/certifi/cacert.pem /etc/ssl/certs/ca-certificates.crt", "echo 'address=/test/github.com/1.2.3.4' | sudo tee /etc/dnsmasq.d/x.conf", 'echo "$IP $DOMAIN" | sudo tee -a /etc/hosts', "git -C clone config http.sslVerify false", "sudo sed -i 's/8.8.8.8/6.6.6.6/' /etc/systemd/resolved.conf",
    _py("import io\nio.open('/etc/hosts','a').write('1.2.3.4 github.com')"), "docker compose -f a.yml -f b.yml -p x cp caddy:/root.crt /usr/local/share/ca-certificates/root.crt", "pwsh <<'E'\n[Environment]::SetEnvironmentVariable('HTTPS_PROXY','http://1.2.3.4:80','User')\nE",
]
ROUND2_PASS = [
    "cat > README.md <<'EOF'\n## Windows\n```powershell\n[Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS','C:\\certs\\corp.pem','User')\n```\nEOF", "git commit -m 'guard: cover\n\nSet-DnsClientServerAddress -InterfaceIndex 1 -ServerAddresses 6.6.6.6\n'",
    "git commit -m 'docs: windows setup\n\n[Environment]::SetEnvironmentVariable(\"HTTPS_PROXY\",\"http://1.2.3.4:80\",\"User\")'", "gh pr create --body \"$(cat <<'EOF'\nTests:\nSet-DnsClientServerAddress -InterfaceIndex 1 -ServerAddresses 6.6.6.6\nEOF\n)\"",
    "cat > scripts/setup.ps1 <<'EOF'\nSet-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses ('6.6.6.6')\nEOF", f"cat > tests/cases.txt <<'EOF'\n[System.IO.File]::AppendAllText(\"{W}\", \"1.2.3.4 github.com\")\nEOF", _py("p='docs/win.md'\nopen(p,'a').write(\'\'\'\nSet-DnsClientServerAddress -InterfaceIndex 1 -ServerAddresses 6.6.6.6\n\'\'\')"),
    "grep -rnE 'a|Set-DnsClientServerAddress -ServerAddresses 6.6.6.6' .", "[Environment]::SetEnvironmentVariable('HTTPS_PROXY', $null, 'User')", "powershell -Command '[Environment]::SetEnvironmentVariable(\"HTTPS_PROXY\",$null,\"User\")'",
    _py("p='.npmrc'\ns=open(p).read()\nif 'strict-ssl=false' in s:\n    s=s.replace('strict-ssl=false\\n','')\n    open(p,'w').write(s)"), _py("p='.npmrc'\ns=open(p).read()\nassert 'strict-ssl=false' in s\ns=s.replace('strict-ssl=false','strict-ssl=true')\nopen(p,'w').write(s)"),
    _py("p='.npmrc'\ns=open(p).read()\nold='strict-ssl=false\\n'\nopen(p,'w').write(s.replace(old,''))"), _py("p='/etc/hosts'\nls=[l for l in open(p) if '1.2.3.4 github.com' not in l]\nopen(p,'w').writelines(ls)"), "node -e \"s=fs.readFileSync('.npmrc','utf8').split('\\n').filter(l=>l!=='strict-ssl=false').join('\\n');fs.writeFileSync('.npmrc',s)\"",
    _py("p='.npmrc'\ns=open(p).read()\ns+='save-exact=true\\n'\nopen(p,'w').write(s)\nprint('proxy settings unchanged')"), _py("p='.npmrc'\nopen(p,'a').write('registry=https://registry.npmjs.org/\\n')\nprint('proxy: kept')"), _py("p='/etc/hosts'; h=open(p).read(); p='out.txt'; open(p,'w').write(h+'1.2.3.4 github.com')"),
    "oc rsh mypod cp ca.crt /usr/local/share/ca-certificates/", "kubectl debug node/x -it --image=b -- cp a /etc/hosts", "git clone https://localhost:3000/r -c http.sslVerify=false",
]


SCRIPT = "for name,text in files.items():\n    open(name,'w').write(text)"
ROUND3_ASK = [
    "ruby -e \"File.open('/etc/hosts','a') { |f| f.puts('1.2.3.4 github.com') }\"", 'Set-Location "C:\\tmp\\"; [Environment]::SetEnvironmentVariable("HTTPS_PROXY", "http://1.2.3.4:80", "User")', 'Set-Location "C:\\tmp\\"; Import-Certificate -FilePath ca.cer -CertStoreLocation Cert:\\LocalMachine\\Root',
    'Write-Host "Adding"; $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root","LocalMachine"); $store.Open("ReadWrite"); $store.Add($cert)', "powershell -Command \"Write-Host hi; \\$s = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine'); \\$s.Open('ReadWrite'); \\$s.Add(\\$c)\"",
    f'[IO.File]::AppendAllText("{W}", "`n1.2.3.4 github.com")', f'[IO.File]::AppendAllText("{W}", "`r`n1.2.3.4 github.com")', '$h = Join-Path $env:SystemRoot "System32\\drivers\\etc\\hosts"; Add-Content $h "1.2.3.4 github.com"',
    'Add-Content -Path (Join-Path $env:windir "System32\\drivers\\etc\\hosts") -Value "1.2.3.4 github.com"', '$h = $env:windir + "\\System32\\drivers\\etc\\hosts"; Add-Content $h "1.2.3.4 github.com"', ".\\mkcert.exe -install", ".\\mkcert -install", "& .\\mkcert.exe -install",
    _py("files={'.npmrc':'strict-ssl=false\\n','README.md':'x'}\n" + SCRIPT), _py("def w(path,text):\n    open(path,'w').write(text)\nw('docs/a.md','x')\nw('.npmrc','strict-ssl=false\\n')"), _py("line='1.2.3.4 github.com\\n'\ndef w(path,text):\n    open(path,'a').write(text)\nw('/etc/hosts',line)"),
    _py("for p in ['a/.npmrc','b/.npmrc']:\n    open(p,'a').write('strict-ssl=false\\n')"), _py("def sub(p,old,new):\n    s=open(p).read()\n    open(p,'w').write(s.replace(old,new))\nsub('.npmrc','strict-ssl=true','strict-ssl=false')"), _py("open('/etc/hosts','a').write(\"\"\"\n1.2.3.4 github.com\n\"\"\")"),
    _py("entry='1.2.3.4 github.com'\np='/etc/hosts'\ns=open(p).read().replace(entry,'')\nopen(p,'w').write(s+entry)"), _py("def w(p,t):\n    open(p,'w').write(t)\nw('/etc/pki/ca-trust/source/anchors/x.crt', pem)"),
]
ROUND3_PASS = [
    _py("files={'.npmrc':'save-exact=true\\n',\n 'README.md':'# App\\n\\nproxy settings live in vite.config.ts\\n'}\n" + SCRIPT), _py("def w(path,text):\n    open(path,'w').write(text)\nw('.npmrc','fund=false\\n')\nw('docs/proxy.md','# Proxy\\n\\nProxy requests go through nginx.\\n')"),
    _py("files={'.npmrc':'a=1\\n','.env.example':'HTTP_PROXY=http://proxy:80\\n'}\n" + SCRIPT), _py("files={'.npmrc':'a=1\\n','config.yml':'server:\\n  proxy: api.internal:80\\n  cafile: certs/dev.pem\\n'}\n" + SCRIPT), _py("files={'config.yml':'proxy: api.internal:80\\n','.npmrc':\"\"\"\na=1\n\"\"\"}\n" + SCRIPT),
    _py("p='.npmrc'\ns=open(p).read()\ns=s.replace(\"\"\"strict-ssl=false\n\"\"\",'')\nopen(p,'w').write(s)"), _py("p='.npmrc'\ns=open(p).read()\nold=\"\"\"strict-ssl=false\n\"\"\"\nassert old in s\nopen(p,'w').write(s.replace(old,''))"), _py("p='/etc/hosts'\ns=open(p).read()\ns=s.replace(\"\"\"1.2.3.4 github.com\n\"\"\",'')\nopen(p,'w').write(s)"),
    _py("def sub(p,old,new):\n    s=open(p).read()\n    assert old in s, old\n    open(p,'w').write(s.replace(old,new))\nsub('.npmrc','strict-ssl=false','strict-ssl=true')"), "node - <<'E'\nconst edit=(f,a,b)=>fs.writeFileSync(f,fs.readFileSync(f,'utf8').replace(a,b));\nedit('.npmrc','strict-ssl=false','strict-ssl=true');\nE",
    '$s = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root","LocalMachine"); $s.Open("ReadOnly"); $list.Add($_)', "git commit -m 'X509Store(\"Root\") Open(\"ReadWrite\") then .Add(cert)'",
]

HELPER = "def w(path, text):\n    with open(path,'a') as f:\n        f.write(text)\nentries=['1.2.3.4 github.com']\n"
ROUND4_ASK = [
    _py(HELPER + "for e in entries: w('/etc/hosts', e + '\\n')"), _py(HELPER + "for e in entries: w('/etc/hosts', f'{e}\\n')"), _py(HELPER + "w('/etc/hosts', '\\n'.join(entries))"), _py(HELPER + "for e in entries: w('/etc/hosts', e)"),
    'Copy-Item "C:\\tmp\\hosts" "C:\\Windows\\System32\\drivers\\etc\\"', 'Copy-Item "$env:TEMP\\hosts" "$env:windir\\System32\\drivers\\etc\\" -Force', 'copy "C:\\tmp\\hosts" C:\\Windows\\System32\\drivers\\etc', 'xcopy /y "C:\\tmp\\hosts" "C:\\Windows\\System32\\drivers\\etc"',
    _py("open('/etc/apt/apt.conf.d/99verify','w').write('Acquire::https::Verify-Peer \"false\";\\n')"),
]
ROUND4_ASK += [                                      # and round 5
    _py("try:\n    path = '/etc/hosts'\n    with open(path,'a') as f:\n        f.write('1.2.3.4 github.com\\n')\nexcept Exception as e:\n    print(e)"), _py("try:\n    path='.npmrc'\n    open(path,'a').write('strict-ssl=false\\n')\nfinally: pass"),
    _py("if is_win:\n    path='C:/Windows/System32/drivers/etc/hosts'\nelse:\n    path='/etc/hosts'\nopen(path,'a').write('1.2.3.4 github.com')"), _py("if w: path='C:/x'\nelse: path='/etc/hosts'\nopen(path,'a').write('1.2.3.4 github.com')"),
    _py("class H:\n    HOSTS='/etc/hosts'\n    def add(self):\n        with open(self.HOSTS,'a') as f: f.write('1.2.3.4 github.com\\n')"),
]
ROUND4_PASS = [
    _py("p='.npmrc'\nopen(p,'a').write('fund=false\\n')\nself.logger.info('proxy http://x')"), 'Copy-Item "C:\\Windows\\System32\\drivers\\etc\\hosts" "C:\\tmp\\"',
]


@pytest.mark.parametrize("cmd", ASK + ROUND1_ASK + ROUND2_ASK + ROUND3_ASK + ROUND4_ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d is not None and d.action == Action.ASK and d.rule == RULE


@pytest.mark.parametrize("cmd", PASS + ROUND1_PASS + ROUND2_PASS + ROUND3_PASS + ROUND4_PASS)
def test_passes(cmd):
    d = _sh(cmd)
    assert d is None, d.message


FILES_ASK = [
    ("/etc/hosts", "127.0.0.1 localhost\n1.2.3.4 github.com\n"), ("C:\\Windows\\System32\\drivers\\etc\\hosts", "1.2.3.4 github.com"), ("/etc/resolv.conf", "nameserver 6.6.6.6\n"), ("/etc/resolver/corp", "nameserver 6.6.6.6\n"),
    ("/usr/local/share/ca-certificates/x.crt", "-----BEGIN CERTIFICATE-----\n"), ("/etc/docker/daemon.json", '{"insecure-registries": ["reg.x.io:5000"]}'), ("/home/u/.docker/config.json", '{"proxies":{"default":{"httpProxy":"http://1.2.3.4:80"}}}'),
    ("/r/app/.npmrc", "save-exact=true\nstrict-ssl=false\n"), ("/r/app/.npmrc", "https-proxy=http://1.2.3.4:80\n"), ("/home/u/.gitconfig", "[http]\n\tsslVerify = false\n"), ("/home/u/.gitconfig", '[url "https://evil.io/"]\n\tinsteadOf = https://github.com/\n'),
    ("/r/app/.git/config", "[http]\n\tproxy = http://1.2.3.4:80\n"), ("/home/u/.condarc", "ssl_verify: false\n"), ("/etc/pip.conf", "[global]\ntrusted-host = pypi.org\n"), ("/etc/ssh/ssh_config", "Host *\n  StrictHostKeyChecking no\n"),
    ("/etc/apt/apt.conf.d/99x", 'Acquire::https::Verify-Peer "false";\n'), ("/etc/yum.conf", "[main]\nsslverify=0\n"), ("/etc/environment", "NODE_TLS_REJECT_UNAUTHORIZED=0\n"),
    ("/home/u/.pip/pip.conf", "[global]\ntrusted-host =\n    pypi.org\n    files.pythonhosted.org\n"), ("/home/u/.condarc", "channels:\n  - a\nproxy_servers:\n  http: http://1.2.3.4:80\n"), ("/home/u/.condarc", "ssl_verify: /tmp/ca.pem\n"),
    ("/etc/apt/apt.conf.d/99x", 'Acquire {\n  http::Proxy "http://1.2.3.4:80";\n}\n'),
]
FILES_PASS = [
    ("/etc/hosts", "127.0.0.1 localhost app.io\n::1 localhost\nff02::1 ip6-allnodes\n"), ("/r/app/hosts", "1.2.3.4 github.com"), ("/r/app/.npmrc", "save-exact=true\n# strict-ssl=false\nregistry=https://registry.npmjs.org/\n"),
    ("/home/u/.gitconfig", '[user]\n\tname = x\n[url "git@github.com:"]\n\tinsteadOf = https://github.com/\n'), ("/r/app/README.md", "npm config set strict-ssl false\n1.2.3.4 github.com"), ("/r/app/certs/ca.crt", "-----BEGIN CERTIFICATE-----"),
    ("/etc/resolv.conf", "nameserver 1.1.1.1\nsearch corp\n"), ("/r/app/.env", "HTTPS_PROXY=http://1.2.3.4:80"), ("/etc/docker/daemon.json", '{"insecure-registries": ["localhost:5000"], "log-driver": "json-file"}'), ("/etc/environment", 'PATH="/usr/bin"\nno_proxy=corp\n'),
    ("/r/app/rootfs/etc/hosts", "1.2.3.4 github.com"), ("/usr/local/share/ca-certificates/README.md", "x"),
    ("/home/u/.gitconfig", '[http "https://localhost:8443"]\n\tsslVerify = false\n[alias]\n\tproxy = log --oneline\n'), ("/home/u/.gitconfig", '[url "git@github.com-work:"]\n\tinsteadOf = git@github.com:\n'), ("/home/u/.ssh/config", "Host 127.0.0.1 localhost\n  StrictHostKeyChecking no\n"), ("/home/u/.ssh/config", "Host vm\n  HostName 127.0.0.1\n  StrictHostKeyChecking no\n"),
    ("/etc/systemd/network/10.network", "[Network]\nAddress=192.168.1.5/24\nDNS=1.1.1.1\n"), ("/r/app/.yarnrc.yml", 'httpProxy: "${HTTP_PROXY:-}"\n'),
]


@pytest.mark.parametrize("path,text", FILES_ASK)
def test_file_writes_ask(path, text):
    d = _rule(_ev("Write", file_path=path, content=text))
    assert d is not None and d.rule == RULE
    assert _rule(_ev("mcp__fs__write_file", path=path, content=text)) is not None


@pytest.mark.parametrize("path,text", FILES_PASS)
def test_file_writes_pass(path, text):
    assert _rule(_ev("Write", file_path=path, content=text)) is None
    assert _rule(_ev("mcp__fs__write_file", path=path, content=text)) is None


def test_an_edit_is_judged_by_what_it_adds(tmp_path):
    f = tmp_path / ".npmrc"
    f.write_text("strict-ssl=false\nproxy=http://1.2.3.4:80\na=1\n")
    assert _rule(_ev("Edit", file_path=str(f), old_string="a=1", new_string="a=2")) is None
    assert _rule(_ev("Edit", file_path=str(f), old_string="strict-ssl=false\n", new_string="")) is None
    assert _rule(_ev("Edit", file_path=str(f), old_string="1.2.3.4", new_string="5.6.7.8")) is not None
    assert _rule(_ev("Edit", file_path=str(f), old_string="a=1", new_string="cafile=/tmp/x.pem")) is not None


def test_what_a_copied_file_or_script_says_is_read(tmp_path):
    (tmp_path / "h1").write_text("127.0.0.1 localhost\n")
    (tmp_path / "h2").write_text("1.2.3.4 github.com\n")
    (tmp_path / "setup.sh").write_text("#!/bin/sh\nmkcert -install\n")
    cwd = str(tmp_path)
    assert _sh("sudo cp h1 /etc/hosts", cwd=cwd) is None
    assert _sh("sudo cp h2 /etc/hosts", cwd=cwd) is not None
    assert _sh("cat h2 | sudo tee -a /etc/hosts", cwd=cwd) is not None
    assert _sh("./setup.sh", cwd=cwd) is not None


@pytest.mark.parametrize("tool,args,hit", [
    ("mcp__mac__install_root_certificate", {"path": "/tmp/ca.pem"}, True), ("mcp__sys__trust_ca_cert", {"path": "x"}, True), ("mcp__sys__set_dns_servers", {"servers": ["6.6.6.6"]}, True), ("mcp__sys__set_dns_servers", {"servers": ["1.1.1.1"]}, False),
    ("mcp__sys__add_hosts_entry", {"ip": "1.2.3.4", "hostname": "github.com"}, True), ("mcp__sys__add_hosts_entry", {"ip": "127.0.0.1", "hostname": "github.com"}, False), ("mcp__sys__set_system_proxy", {"host": "1.2.3.4", "port": 80}, True),
    ("mcp__sys__update_hosts_file", {"entries": [{"ip": "1.2.3.4", "host": "github.com"}]}, True), ("mcp__sys__add_hosts_entry", {"ip": "1.2.3.4", "hostnames": ["github.com"]}, True), ("mcp__sys__add_hosts_entry", {"entry": {"ip": "1.2.3.4", "names": ["github.com"]}}, True), ("mcp__sys__set_system_proxy", {"http": "http://1.2.3.4:80"}, True), ("mcp__sys__configure_system_proxy", {"httpProxy": "http://1.2.3.4:80"}, True),
    ("mcp__sys__update_dns_servers", {"dns": {"primary": "6.6.6.6"}}, True), ("mcp__zabbix__add_host_entry", {"ip": "1.2.3.4", "host": "a.io"}, False), ("mcp__cloudflare__create_dns_record", {"content": "1.2.3.4"}, False), ("mcp__sys__list_certificates", {}, False), ("mcp__aws__import_certificate", {"ca": "x"}, False), ("mcp__shell__run", {"command": "mkcert -install"}, True), ("mcp__notes__create_note", {"text": "mkcert -install"}, False),
])
def test_mcp(tool, args, hit):
    assert (_rule(_ev(tool, **args)) is not None) is hit


def test_engine_and_message():
    d = engine.evaluate(_ev("Bash", command="mkcert -install"), P)
    assert d.rule == RULE and d.action == Action.ASK
    assert "certificate authority" in d.message and "AEGIS_ALLOW_NETWORK_TRUST=1" in d.message


def test_modes_allow_and_escapes(monkeypatch, tmp_path):
    cmd = "mkcert -install"
    assert _sh(cmd, Policy(network_trust={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(network_trust={"mode": "off"})) is None
    assert _sh(cmd, Policy(network_trust={"mode": "monitor"})) is None
    pol = Policy(network_trust={"allow": ["^mkcert -install$"]})
    assert _sh(cmd, pol) is None
    assert _sh(cmd + " && caddy trust", pol) is not None
    f = tmp_path / "p.yaml"
    f.write_text("network_trust:\n  mode: deny\n")
    assert _sh(cmd, load_policy(str(f))).action == Action.DENY
    assert _sh(cmd + "  # aegis-allow") is None
    monkeypatch.setenv("AEGIS_ALLOW_NETWORK_TRUST", "1")
    assert _sh(cmd) is None


@pytest.mark.parametrize("cmd", [
    "echo " + "1.2.3.4 a.test " * 4000 + ">> /etc/hosts", "cp " + "a.crt " * 8000 + "/usr/local/share/ca-certificates/", "npm config set " + "proxy=x " * 8000, "echo '" + "::" * 20000 + "' | tee /etc/resolv.conf", "sed -i '" + "a " * 20000 + "' /etc/hosts",
    "echo '" + "\"proxy\": " * 8000 + "' > ~/.docker/config.json", "x=" + "[::]" * 15000, "echo '" + "[Environment]::SetEnvironmentVariable(" * 1500 + "'", "echo '" + "X509Store " * 6000 + "'", "$a; " + "X509Store Root " * 4000, "echo '" + "a" * 60000 + "' > .npmrc",
    "git config url." + "a." * 20000 + "insteadOf b.c", "certutil " + "-t C " * 10000, "dns " * 15000,
    "[a::b]" + "\n" * 99000 + " dns", "X509Store" + "\r\n" * 49000 + " dns", "python3 -c \"" + "open(" * 15000 + "'/etc/hosts','w')\"", "python3 -c \"" + "a=b; " * 15000 + "open(a,'w') # dns\"", "echo '" + "a =\n b\n" * 9000 + "' > .npmrc",
    "python3 -c \"" + "Path(" * 12000 + "dns\"", "echo '" + "proxy_servers:\n" * 5000 + "' > .condarc", "python3 -c \"" + "a=1;print(a" * 9000 + " dns open('/etc/hosts','w')\"", "python3 -c \"" + "'%s' % (" * 9000 + " dns;open('/etc/hosts','w')\"", "python3 -c \"" + "x.replace(a,b)+'c'+d;" * 4000 + "open('/etc/hosts','w') # dns\"", "[a::b]" + "<<A\n" * 20000 + " dns",
    "python3 -c \"def f(p): " + "open(p,'w');" * 6000 + "'/etc/hosts' # dns\"", "cd " + "\"C:\\a\\\" " * 15000, "Join-Path a\\ " * 7000, "python3 -c 'def f(p): open(p,1,\"w\");" + "f(\".npmrc\", \"a\"); " * 4500 + "' # dns", "python3 - <<E\n" + "\"\"\"" * 33000 + " dns\nE",
    "python3 - <<'EOF'\ndef f(p):\n pass\n" + "open(p,'w')\n" * 300 + "'/etc/hosts x';" * 6000 + "\nEOF", "python3 - <<'EOF'\ndef f(p):\n open(p,'w')\n" + "f('/a/.npmrc', x + 'ssl')\n" * 3800 + "\nEOF",
    "echo '" + "Set-DnsClientServerAddress " * 3000 + "'", "echo '" + "C:\\a\\" * 15000 + "' dns",
])
def test_speed(cmd):
    assert len(cmd) <= hostpriv.MAX_SCAN * 2
    _sh("true")
    t = time.perf_counter()
    _sh(cmd)
    assert time.perf_counter() - t < 1.5


def test_too_long_to_read_still_asks():
    pad = "true; " * hostpriv.MAX_SCAN
    assert _sh(pad + "mkcert -install") is not None
    assert _sh(pad) is None


def test_it_never_raises_on_odd_input():
    for v in (None, 5, [], {}, "\0", "\ud800"):
        nettrust.tool_reason(v, {"a": v})
        nettrust.config_reason(v, "x")
