# Nexus Ollama Local TLS

Eternal connects Nexus to the host's local Ollama API through a loopback-only
stunnel service:

```text
Nexus -- verified HTTPS --> 127.0.0.1:11435 (stunnel)
stunnel -- HTTP --> 127.0.0.1:11434 (Ollama)
```

Only the Nexus-to-stunnel hop uses TLS. The stunnel listener and Ollama backend
must remain on IPv4 loopback; do not expose either port to a LAN, tailnet, or
public network.

## Host prerequisites

An Owner must install stunnel through an approved host package source and
create the dedicated `eternal-nexus-proxy` system user and same-named primary
group before running `eternalctl nexus prepare`. Eternal does not install
packages or create host accounts.

Example account creation on a compatible Linux host:

```sh
useradd --system --user-group \
  --home-dir /var/lib/eternal-nexus-proxy \
  --create-home \
  --shell /usr/sbin/nologin \
  eternal-nexus-proxy
```

The proxy account must differ from the Nexus service account. `nexus prepare`
creates `<NX_BASE_DIR>/proxy` as `root:<proxy-group>` mode `0750`.

## Provisioning certificates

The Owner provisions a local CA and a server certificate. Keep the CA private
key in a root-only directory outside paths readable by either service. The
CA certificate is public and belongs at
`<NX_BASE_DIR>/config/ollama-ca.pem`, owned by `root:<Nexus-primary-group>`
with mode `0440`.

Create a private CA work directory outside service-readable paths and set
`NX_BASE_DIR`, `CA_KEY_DIR`, `NEXUS_GROUP`, and `PROXY_GROUP` for the following
commands. The CA key is not copied into the Nexus base directory.

```sh
umask 077
install -d -o root -g root -m 0700 "$CA_KEY_DIR"

openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
  -keyout "$CA_KEY_DIR/ollama-ca.key" \
  -out "$NX_BASE_DIR/config/ollama-ca.pem" \
  -subj "/CN=Eternal Ollama Local CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"

chown root:"$NEXUS_GROUP" "$NX_BASE_DIR/config/ollama-ca.pem"
chmod 0440 "$NX_BASE_DIR/config/ollama-ca.pem"
```

Create a server key and certificate with an IP subject alternative name for
`127.0.0.1`, then sign it with the local CA:

```sh
openssl req -new -newkey rsa:2048 -nodes -sha256 \
  -keyout "$CA_KEY_DIR/ollama-server.key" \
  -out "$CA_KEY_DIR/ollama-server.csr" \
  -subj "/CN=127.0.0.1"

cat > "$CA_KEY_DIR/ollama-server.ext" <<'EOF'
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
authorityKeyIdentifier=keyid,issuer
EOF

openssl x509 -req -sha256 -days 3650 \
  -in "$CA_KEY_DIR/ollama-server.csr" \
  -CA "$NX_BASE_DIR/config/ollama-ca.pem" \
  -CAkey "$CA_KEY_DIR/ollama-ca.key" \
  -CAcreateserial \
  -out "$CA_KEY_DIR/ollama-server.crt" \
  -extfile "$CA_KEY_DIR/ollama-server.ext" \
  -extensions server

openssl verify -CAfile "$NX_BASE_DIR/config/ollama-ca.pem" \
  -purpose sslserver -verify_ip 127.0.0.1 \
  "$CA_KEY_DIR/ollama-server.crt"
```

Install the certificate and private key together as the proxy bundle. The
proxy user can read this bundle; the Nexus service user cannot:

```sh
cat "$CA_KEY_DIR/ollama-server.key" "$CA_KEY_DIR/ollama-server.crt" \
  > "$NX_BASE_DIR/proxy/ollama-server.pem"
chown root:"$PROXY_GROUP" "$NX_BASE_DIR/proxy/ollama-server.pem"
chmod 0640 "$NX_BASE_DIR/proxy/ollama-server.pem"
```

Do not copy the CA private key into the proxy bundle or the Nexus service's
readable configuration directory.

## Start and renew

After provisioning, run `eternalctl nexus start`. It performs static preflight,
renders the fixed loopback stunnel configuration and systemd units, starts the
proxy, verifies the Ollama model over HTTPS, and starts Nexus only if that
probe succeeds. A failed probe stops the proxy and refuses to start Nexus.
Stopping Nexus also stops its proxy.

To renew the server certificate, stop Nexus, replace the proxy bundle with a
new certificate signed by the same CA and with the same IP SAN, then start
Nexus again. For CA rotation, update both the trusted CA certificate and the
server bundle before starting Nexus. Restart Nexus after any CA change because
Node reads `NODE_EXTRA_CA_CERTS` at process startup. No automatic rotation is
performed.
