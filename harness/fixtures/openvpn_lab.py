import signal
import os
import pathlib
import subprocess
import socketserver
import threading
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def run(*args):
    subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

os.chdir("/tmp")
run("openssl","req","-x509","-newkey","rsa:2048","-noenc","-keyout","ca.key","-out","ca.pem","-days","1","-subj","/CN=Quiet Port fixture CA")
run("openssl","req","-new","-newkey","rsa:2048","-noenc","-keyout","server.key","-out","server.csr","-subj","/CN=quiet-port-fixture")
pathlib.Path("ext.cnf").write_text("keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n")
run("openssl","x509","-req","-in","server.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-out","server.pem","-days","1","-extfile","ext.cnf")
run("openssl","req","-new","-newkey","rsa:2048","-noenc","-keyout","client.key","-out","client.csr","-subj","/CN=quiet-port-client")
run("openssl","req","-new","-newkey","rsa:2048","-noenc","-keyout","no-cn.key","-out","no-cn.csr","-subj","/C=RU")
run("openssl","x509","-req","-in","no-cn.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-out","no-cn.pem","-days","1","-extfile","ext.cnf")
fingerprint=subprocess.check_output(["openssl","x509","-in","no-cn.pem","-noout","-fingerprint","-sha256"],text=True).split("=",1)[1].strip()
pathlib.Path("client-ext.cnf").write_text("keyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
run("openssl","x509","-req","-in","client.csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial","-out","client.pem","-days","1","-extfile","client-ext.cnf")
pathlib.Path("/opt/quiet-port-fixture-auth.sh").write_text("""#!/bin/sh
{
 IFS= read -r username
 IFS= read -r password || :
} < "$1"
[ "$username" = "fixture-user" ] || exit 1
case "$password" in
  fixture-password|SCRV1:Zml4dHVyZS1wYXNzd29yZA==:MTIzNDU2) exit 0;;
  *) exit 1;;
esac
""")
pathlib.Path("/opt/quiet-port-fixture-auth.sh").chmod(0o700)
ip=subprocess.check_output(["hostname","-i"],text=True).split()[0]
children=[]
children_by_port={}
for port,network in ((11940,"10.212.240.0"),(11941,"10.212.241.0"),(11942,"10.212.242.0"),(11943,"10.212.243.0"),(11944,"10.212.244.0"),(11945,"10.212.245.0")):
    config=pathlib.Path(f"server{port}.conf")
    auth_args='setenv QUIET_PORT_TEST_MFA 1\n' if port in (11941,11945) else ""
    verify="/opt/quiet-port-fixture-auth.sh"
    if port in (11941,11945):
        verify="/opt/quiet-port-fixture-mfa.sh"
        pathlib.Path(verify).write_text(pathlib.Path("/opt/quiet-port-fixture-auth.sh").read_text().replace("fixture-password|",""))
        pathlib.Path(verify).chmod(0o700)
    auth_config = "verify-client-cert require\nremote-cert-tls client" if port in (11942,11943) else (
        f"verify-client-cert none\nusername-as-common-name\nscript-security 2\nauth-user-pass-verify {verify} via-file")
    server_cert="no-cn" if port in (11943,11944,11945) else "server"
    transport="tcp-server" if port in (11944,11945) else "udp"
    config.write_text(f"""dev tun
proto {transport}
port {port}
server {network} 255.255.255.0
topology subnet
push "ping-restart 8"
ca /tmp/ca.pem
cert /tmp/{server_cert}.pem
key /tmp/{server_cert}.key
dh none
{auth_config}
data-ciphers AES-256-GCM
disable-dco
verb 3
"""+auth_args)
    child=subprocess.Popen(["openvpn","--config",str(config)])
    children.append(child)
    children_by_port[port]=child
time.sleep(1)
if any(p.poll() is not None for p in children):sys.exit("Fixture OpenVPN could not start")

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/pause-no-cn-password", "/resume-no-cn-password"):
            sig = signal.SIGSTOP if self.path.startswith("/pause") else signal.SIGCONT
            children_by_port[11944].send_signal(sig)
            body=b"fixture signal sent"
        elif self.path == "/restart-no-cn-password":
            children_by_port[11944].send_signal(signal.SIGUSR1)
            body=b"fixture restarting"
        elif self.path == "/fingerprint":
            body=fingerprint.encode()
        elif self.path.startswith("/profile/"):
            mode=self.path.rsplit("/",1)[-1]
            use_mfa=mode in ("mfa","no-cn-mfa")
            no_cn=mode.startswith("no-cn")
            use_cert=mode in ("cert","no-cn","no-cn-bad-ca")
            port={"cert":11942,"mfa":11941,"no-cn":11943,"no-cn-bad-ca":11943,
                  "no-cn-password":11944,"no-cn-mfa":11945}.get(mode,11940)
            transport="tcp-client" if mode in ("no-cn-password","no-cn-mfa") else "udp"
            ca="client.pem" if mode=="no-cn-bad-ca" else "ca.pem"
            auth=("<cert>\n"+pathlib.Path("client.pem").read_text()+"</cert>\n<key>\n"+
                  pathlib.Path("client.key").read_text()+"</key>\n") if use_cert else "auth-user-pass\n"
            body=(f"client\ndev tun\ndev-type tun\nserver-poll-timeout 8\npush-peer-info\nproto {transport}\nremote {ip} {port}\nnobind\n"
               "remote-cert-tls server\n"+("lport 0\n" if no_cn else "verify-x509-name quiet-port-fixture name\n")+
               "data-ciphers AES-256-GCM\n"+('static-challenge "Test code" 0\n' if use_mfa else "")+
               "<ca>\n"+pathlib.Path(ca).read_text()+"</ca>\n"+auth).encode()
        else:body=f"fixture via {self.connection.getsockname()[0]}".encode()
        self.send_response(200)
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*_):pass

class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"udp-echo:"+data, self.client_address)

udp = socketserver.UDPServer(("0.0.0.0",9091), DatagramEcho)
threading.Thread(target=udp.serve_forever, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0",9090),Echo).serve_forever()
