FROM python:3.12-slim-bookworm AS openvpn3
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ git ninja-build pkg-config libasio-dev libcap-dev libfmt-dev liblz4-dev libjsoncpp-dev libssl-dev libxxhash-dev
RUN git clone --depth 1 --branch release/3.11.8 https://github.com/OpenVPN/openvpn3.git /src && test "$(git -C /src rev-parse HEAD)" = 4f3bdef73245d4ee9e8216c5d65baccc9568f6ef
COPY harness/tools/patch_openvpn3.py /tmp/patch_openvpn3.py
RUN python /tmp/patch_openvpn3.py /src/test/ovpncli/cli.cpp && cmake -GNinja -S /src -B /out -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF && cmake --build /out --target ovpncli --parallel 2

# Only the isolated harness needs an OpenVPN server binary.
FROM python:3.12-slim-bookworm AS fixture
RUN apt-get update && apt-get install -y --no-install-recommends openvpn iproute2 openssl && rm -rf /var/lib/apt/lists/*

FROM python:3.12-slim-bookworm AS gateway
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates libfmt9 libjsoncpp25 libxxhash0 && rm -rf /var/lib/apt/lists/*
COPY --from=openvpn3 /out/test/ovpncli/ovpncli /usr/local/bin/quiet-port-ovpn3
COPY --from=openvpn3 /src/LICENSE.md /usr/share/doc/quiet-port-openvpn3/LICENSE.md
COPY --from=openvpn3 /src/LICENSES/ /usr/share/doc/quiet-port-openvpn3/LICENSES/
COPY harness/tools/patch_openvpn3.py /usr/share/doc/quiet-port-openvpn3/patch_openvpn3.py
RUN printf '%s\n' 'OpenVPN 3 Core release/3.11.8 (4f3bdef73245d4ee9e8216c5d65baccc9568f6ef)' 'Source: https://github.com/OpenVPN/openvpn3/tree/4f3bdef73245d4ee9e8216c5d65baccc9568f6ef' 'Local modifications: patch_openvpn3.py' > /usr/share/doc/quiet-port-openvpn3/SOURCE.txt
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY quiet_port ./quiet_port
ARG QUIET_PORT_VERSION=dev
LABEL org.opencontainers.image.version="${QUIET_PORT_VERSION}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 QUIET_PORT_VERSION=${QUIET_PORT_VERSION}
CMD ["uvicorn","quiet_port.main:app","--host","0.0.0.0","--port","8080","--no-proxy-headers","--no-access-log","--limit-concurrency","48"]
