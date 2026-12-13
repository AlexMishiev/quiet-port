"""Compose on stdin: no checkout, host mounts, Docker socket, or shell execution."""
import json
import os
import re

from .ports import canonical, canonical_bindings, LOCAL

PROJECT = "quiet-port-standalone"
_VERSION = os.getenv("QUIET_PORT_VERSION", "")
_RELEASE_TAG = _VERSION if re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", _VERSION) else "v1.0.1"
IMAGE = f"ghcr.io/alexmishiev/quiet-port:{_RELEASE_TAG}"


def deployment(instance, admin_port):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", instance):
        raise ValueError("Invalid Quiet Port instance name")
    if type(admin_port) is not int or not 1024 <= admin_port <= 65535 or admin_port == 8080:
        raise ValueError("Invalid local admin port")
    return instance, admin_port


def image_reference(value):
    if not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value):
        raise ValueError("Invalid Quiet Port image reference")
    return value


def layout(ports=(), bindings=None, *, instance=PROJECT, admin_port=18480, image=IMAGE):
    image = image_reference(image)
    instance, admin_port = deployment(instance, admin_port)
    ports = canonical(ports)
    addresses = canonical_bindings(ports, bindings)
    if admin_port in ports:
        raise ValueError("Service ports cannot include the admin port")
    return {
        "name": instance,
        "services": {"gateway": {
            "image": image,
            "container_name": instance,
            "ports": [f"{LOCAL}:{admin_port}:8080/tcp"] + [
                f"{addresses[str(port)]}:{port}:{port}/{proto}"
                for port in ports for proto in ("tcp", "udp")
            ],
            "environment": {
                "QUIET_PORT_STANDALONE": "1",
                "QUIET_PORT_INSTANCE": instance,
                "QUIET_PORT_IMAGE": image,
                "QUIET_PORT_ADMIN_PORT": str(admin_port),
                "QUIET_PORT_PORT_SETTINGS": "/data/port-settings",
                "QUIET_PORT_ACTIVE_PORTS": ",".join(map(str, ports)),
                "QUIET_PORT_ACTIVE_BINDINGS": json.dumps(addresses, separators=(",", ":")),
            },
            "cap_drop": ["ALL"],
            "cap_add": ["NET_ADMIN", "NET_RAW"],
            "devices": ["/dev/net/tun:/dev/net/tun"],
            "security_opt": ["no-new-privileges:true"],
            "read_only": True,
            "tmpfs": ["/run/quiet-port:rw,nosuid,nodev,noexec,mode=0700,size=8m",
                      "/tmp:rw,nosuid,nodev,noexec,size=8m"],
            "volumes": ["vault:/data"],
            "healthcheck": {
                "test": ["CMD", "python", "-c", 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8080/health",timeout=2)'],
                "interval": "6s", "timeout": "3s", "retries": 5,
            },
        }},
        "volumes": {"vault": {"name": instance + "-data"}},
    }


def parse_bindings(values):
    ports, addresses = [], {}
    for value in values:
        number, sep, address = value.partition("=")
        if not sep or not number.isascii() or not number.isdecimal() or len(number) > 5:
            raise ValueError("Expected PORT=IPv4")
        port = int(number)
        ports.append(port)
        addresses[str(port)] = address
    return canonical(ports), canonical_bindings(ports, addresses)


def _guard(container_id):
    if not re.fullmatch(r"[0-9a-f]{12,64}", container_id):
        raise ValueError("Unrecognized Docker container identity")
    return [
        f"$quietPortId = '{container_id}'",
        "$quietPortRaw = docker inspect --type container $quietPortId",
        "if ($LASTEXITCODE -ne 0 -or -not $quietPortRaw) { throw 'Quiet Port: expected container was not found' }",
        "$quietPortCurrent = ($quietPortRaw | ConvertFrom-Json) | Select-Object -First 1",
        "if (-not $quietPortCurrent.Id.StartsWith($quietPortId)) { throw 'Quiet Port: wrong container' }",
    ]


_PORT_PREFLIGHT = r'''$quietPortOld = @{}
foreach ($quietPortPort in $quietPortCurrent.HostConfig.PortBindings.PSObject.Properties) {
    if ($quietPortPort.Name -eq '8080/tcp') { continue }
    if ($quietPortPort.Name -notmatch '^([0-9]{4,5})/(tcp|udp)$') { throw 'Quiet Port: unexpected current port layout' }
    $quietPortNumber = $Matches[1]
    $quietPortPair = @($quietPortPort.Value)
    if ($quietPortPair.Count -ne 1 -or $quietPortPair[0].HostPort -ne $quietPortNumber) {
        throw 'Quiet Port: cannot safely rebuild the current port layout'
    }
    $quietPortAddress = $quietPortPair[0].HostIp
    if ($quietPortOld.ContainsKey($quietPortNumber) -and $quietPortOld[$quietPortNumber] -ne $quietPortAddress) {
        throw 'Quiet Port: current TCP and UDP bindings do not agree'
    }
    $quietPortOld[$quietPortNumber] = $quietPortAddress
}
$quietPortOldBindings = @($quietPortOld.Keys | ForEach-Object { "$_=$($quietPortOld[$_])" })
$quietPortPeers = @(docker ps -q)
if ($LASTEXITCODE -ne 0) { throw 'Quiet Port: could not check occupied ports' }
$quietPortOccupied = @()
foreach ($quietPortPeer in $quietPortPeers) {
    if ($quietPortCurrent.Id.StartsWith($quietPortPeer)) { continue }
    $quietPortPeerRaw = docker inspect --type container --format '{{json .Name}} {{json .NetworkSettings.Ports}}' $quietPortPeer
    if ($LASTEXITCODE -ne 0 -or -not $quietPortPeerRaw) { throw 'Quiet Port: container list changed; try again' }
    $quietPortPeerName, $quietPortPeerJson = $quietPortPeerRaw -split ' ', 2
    $quietPortPeerName = $quietPortPeerName | ConvertFrom-Json
    $quietPortPublished = $quietPortPeerJson | ConvertFrom-Json
    if (-not $quietPortPublished) { continue }
    foreach ($quietPortBinding in $quietPortPublished.PSObject.Properties) {
        if ($quietPortBinding.Name -notmatch '/(tcp|udp)$') { continue }
        $quietPortProtocol = $Matches[1]
        foreach ($quietPortMapping in @($quietPortBinding.Value)) {
            if ($quietPortMapping.HostPort) {
                $quietPortOccupied += [pscustomobject]@{
                    Port=$quietPortMapping.HostPort; IP=$quietPortMapping.HostIp;
                    Protocol=$quietPortProtocol; Name=$quietPortPeerName
                }
            }
        }
    }
}
foreach ($quietPortRequest in $quietPortBindings) {
    $quietPortNumber, $quietPortAddress = $quietPortRequest -split '=', 2
    $quietPortHits = @($quietPortOccupied | Where-Object {
        $_.Port -eq $quietPortNumber -and
        ($_.IP -in @('', '0.0.0.0', '::', $quietPortAddress) -or
         ($quietPortAddress -eq '0.0.0.0' -and $_.IP -notlike '*:*'))
    })
    if ($quietPortHits.Count) {
        $quietPortHit = $quietPortHits[0]
        throw "Quiet Port: $quietPortAddress`:$quietPortNumber/$($quietPortHit.Protocol) is already used by $($quietPortHit.Name). No changes made."
    }
    $quietPortOwnIP = $quietPortOld[$quietPortNumber]
    if ($quietPortOwnIP -and ($quietPortAddress -eq $quietPortOwnIP -or
        $quietPortAddress -eq '0.0.0.0' -or $quietPortOwnIP -eq '0.0.0.0')) { continue }
    foreach ($quietPortProtocol in @('Tcp','Udp')) {
        $quietPortSocket = $null
        try {
            $quietPortSocketType = if ($quietPortProtocol -eq 'Tcp') {'Stream'} else {'Dgram'}
            $quietPortSocket = [System.Net.Sockets.Socket]::new('InterNetwork',$quietPortSocketType,$quietPortProtocol)
            $quietPortSocket.ExclusiveAddressUse = $true
            $quietPortSocket.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($quietPortAddress),[int]$quietPortNumber))
        } catch {
            throw "Quiet Port: cannot reserve $quietPortAddress`:$quietPortNumber/$quietPortProtocol. Port busy or IP unavailable. No changes made."
        } finally {
            if ($quietPortSocket) { $quietPortSocket.Dispose() }
        }
    }
}'''


def _script(lines):
    return "& {\n" + "\n".join("    " + line if line else "" for line in lines) + "\n}"


def powershell_command(ports=(), bindings=None, *, container_id, instance=PROJECT, admin_port=18480, image=IMAGE):
    image = image_reference(image)
    ports = canonical(ports)
    addresses = canonical_bindings(ports, bindings)
    instance, admin_port = deployment(instance, admin_port)
    if admin_port in ports:
        raise ValueError("Service ports cannot include the admin port")
    lines = _guard(container_id)
    lines += [
        f"$quietPortName = '{instance}'",
        f"$quietPortAdmin = '{admin_port}'",
        "$quietPortLabels = $quietPortCurrent.Config.Labels",
        "$quietPortVault = @($quietPortCurrent.Mounts | Where-Object {",
        "    $_.Type -eq 'volume' -and $_.Destination -eq '/data' -and $_.Name -eq ($quietPortName + '-data')",
        "})",
        "$quietPortAdminBinding = @($quietPortCurrent.HostConfig.PortBindings.'8080/tcp' | Where-Object {",
        "    $_.HostIp -eq '127.0.0.1' -and $_.HostPort -eq $quietPortAdmin",
        "})",
        "if ($quietPortCurrent.Name -ne ('/' + $quietPortName) -or",
        "    $quietPortLabels.'com.docker.compose.project' -ne $quietPortName -or",
        "    $quietPortLabels.'com.docker.compose.service' -ne 'gateway' -or",
        f"    $quietPortCurrent.Config.Image -ne '{image}' -or",
        "    $quietPortVault.Count -ne 1 -or $quietPortAdminBinding.Count -ne 1) {",
        "    throw 'Quiet Port: this command does not match the running deployment. No changes made.'",
        "}",
        "",
        "$quietPortBindings = @(",
    ]
    lines.extend(f"    '{port}={addresses[str(port)]}'" for port in ports)
    flags = "" if (instance, admin_port) == (PROJECT, 18480) else f" --instance '{instance}' --admin-port {admin_port}"
    if image != IMAGE:
        flags += f" --image '{image}'"
    lines += [")", "", *_PORT_PREFLIGHT.splitlines(), ""]
    lines += [
        "$quietPortCompose = docker run --rm --pull never --network none --entrypoint python `",
        f"    '{image}' -m quiet_port.standalone{flags} @quietPortBindings",
        "if ($LASTEXITCODE -ne 0 -or -not $quietPortCompose) { throw 'Quiet Port: could not prepare Compose config' }",
        "$quietPortMatch = $quietPortCompose | docker compose -p $quietPortName -f - ps -q gateway",
        "if ($LASTEXITCODE -ne 0 -or @($quietPortMatch).Count -ne 1 -or",
        "    $quietPortMatch -notmatch '^[0-9a-f]{12,64}$' -or -not $quietPortCurrent.Id.StartsWith($quietPortMatch)) {",
        "    throw 'Quiet Port: Compose points to another container. No changes made.'",
        "}",
        "$quietPortRollback = docker run --rm --pull never --network none --entrypoint python `",
        f"    '{image}' -m quiet_port.standalone{flags} @quietPortOldBindings",
        "if ($LASTEXITCODE -ne 0 -or -not $quietPortRollback) { throw 'Quiet Port: could not prepare rollback. No changes made.' }",
        "$quietPortCompose | docker compose -p $quietPortName -f - up -d --no-build --pull never --wait",
        "if ($LASTEXITCODE -ne 0) {",
        "    Write-Warning 'Quiet Port: applying ports failed; restoring previous port bindings.'",
        "    $quietPortRollback | docker compose -p $quietPortName -f - up -d --no-build --pull never --wait",
        "    if ($LASTEXITCODE -ne 0) { throw 'Quiet Port: rollback failed; the volume was not removed.' }",
        "    throw 'Quiet Port: failed to apply new ports; previous bindings restored.'",
        "}",
    ]
    return _script(lines)


def compose_command(container_id, ports_configured):
    files = "-f compose.yaml" if ports_configured else "-f compose.yaml -f .runtime/ports.compose.yaml"
    return _script(_guard(container_id) + [
        "$quietPortProject = $quietPortCurrent.Config.Labels.'com.docker.compose.project'",
        "if (-not $quietPortProject -or $quietPortCurrent.Config.Labels.'com.docker.compose.service' -ne 'gateway') {",
        "    throw 'Quiet Port: this instance is not a Compose gateway. No changes made.'",
        "}",
        f"$quietPortMatch = docker compose -p $quietPortProject {files} ps -q gateway",
        "if ($LASTEXITCODE -ne 0 -or @($quietPortMatch).Count -ne 1 -or",
        "    $quietPortMatch -notmatch '^[0-9a-f]{12,64}$' -or -not $quietPortCurrent.Id.StartsWith($quietPortMatch)) {",
        "    throw 'Quiet Port: wrong Compose project or folder. No changes made.'",
        "}",
        f"docker compose -p $quietPortProject {files} up -d --no-build",
    ])


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--instance", default=PROJECT)
    parser.add_argument("--admin-port", type=int, default=18480)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("bindings", nargs="*")
    args = parser.parse_args()
    try:
        print(json.dumps(layout(*parse_bindings(args.bindings), instance=args.instance, admin_port=args.admin_port, image=args.image)))
    except ValueError as error:
        parser.error(str(error))
