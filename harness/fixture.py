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
for port,network in ((11940,"10.212.240.0"),(11941,"10.212.241.0")):
    config=pathlib.Path(f"server{port}.conf")
    auth_args="" if port==11940 else 'setenv QUIET_PORT_TEST_MFA 1\n'
    verify="/opt/quiet-port-fixture-auth.sh"
    if port==11941:
        verify="/opt/quiet-port-fixture-mfa.sh"
        pathlib.Path(verify).write_text(pathlib.Path("/opt/quiet-port-fixture-auth.sh").read_text().replace("fixture-password|",""))
        pathlib.Path(verify).chmod(0o700)
    config.write_text(f"""dev tun
proto udp
port {port}
server {network} 255.255.255.0
topology subnet
ca /tmp/ca.pem
cert /tmp/server.pem
key /tmp/server.key
dh none
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify {verify} via-file
data-ciphers AES-256-GCM
disable-dco
verb 3
"""+auth_args)
    children.append(subprocess.Popen(["openvpn","--config",str(config)]))
time.sleep(1)
if any(p.poll() is not None for p in children):sys.exit("Fixture OpenVPN could not start")

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/profile/"):
            mode=self.path.rsplit("/",1)[-1]
            use_mfa=mode=="mfa"
            body=(f"client\ndev tun\ndev-type tun\nserver-poll-timeout 8\npush-peer-info\nproto udp\nremote {ip} {11941 if use_mfa else 11940}\nnobind\n"
               "remote-cert-tls server\nverify-x509-name quiet-port-fixture name\nauth-user-pass\n"
               "data-ciphers AES-256-GCM\n"+('static-challenge "Test code" 0\n' if use_mfa else "")+
               "<ca>\n"+pathlib.Path("ca.pem").read_text()+"</ca>\n").encode()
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
