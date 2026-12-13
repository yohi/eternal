#!/usr/bin/env bash
set -euo pipefail

readonly IMAGE_NAME="ubuntu-26.04-server-cloudimg-amd64.img"
readonly IMAGE_SHA256="28e6cfe70a195c262710462f8047639f7948b48adcb4a3f1417fe1a53850ab6d"
readonly IMAGE_BASE_URL="https://cloud-images.ubuntu.com/releases/resolute/release"
readonly IMAGE_SIGNING_FINGERPRINT="D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81"
readonly CHRONOS_IMAGE_ID="sha256:dc763d6b2fa685cdb9369ab56b5e8dcbe15b4974fb5dd21bd1d6a8d577a09e09"
readonly CADDY_IMAGE="caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
readonly TARGET_MAC="52:54:00:13:14:02"
readonly GATEWAY_MAC="52:54:00:13:14:01"
readonly TARGET_MGMT_MAC="52:54:00:13:24:02"
readonly GATEWAY_MGMT_MAC="52:54:00:13:24:01"
readonly LAB_NETWORK_PORT="49731"
readonly TARGET_SSH_PORT="22422"
readonly GATEWAY_SSH_PORT="22423"
readonly LAB_USER="eternal-lab"
readonly LAB_ROOT="${XDG_DATA_HOME:-"$HOME/.local/share"}/eternal-isolated-lab"
readonly OWNERSHIP_MARKER="$LAB_ROOT/.eternal-isolated-lab-owned"
readonly TARGET_RAM_MB=8192
readonly GATEWAY_RAM_MB=2048

fail() {
    printf '隔離Lab: %s\n' "$*" >&2
    exit 1
}

need_command() {
    command -v "$1" >/dev/null 2>&1 || fail "必要なコマンドがありません: $1"
}

assert_owned_lab() {
    [[ -d "$LAB_ROOT" && ! -L "$LAB_ROOT" ]] \
        || fail "Lab root must be a real directory, not a symlink: $LAB_ROOT"
    [[ "$(stat -c '%u:%a' "$LAB_ROOT")" == "$(id -u):700" ]] \
        || fail "Lab root must be owned by the current user with mode 0700"
    [[ -f "$OWNERSHIP_MARKER" && ! -L "$OWNERSHIP_MARKER" ]] \
        || fail "Lab所有マーカーがありません。既存データを変更しません: $LAB_ROOT"
    [[ "$(stat -c '%u' "$OWNERSHIP_MARKER")" == "$(id -u)" ]] \
        || fail "Lab所有者が現在のユーザーではありません"
}

write_seed() {
    local role="$1" hostname="$2" address="$3" lab_mac="$4" mgmt_mac="$5" ssh_port="$6"
    local role_dir="$LAB_ROOT/$role" pubkey user_data
    pubkey="$(cat "$LAB_ROOT/lab_ed25519.pub")"
    user_data="$role_dir/user-data"

    cat > "$user_data" <<EOF
#cloud-config
hostname: $hostname
manage_etc_hosts: true
ssh_pwauth: false
disable_root: true
users:
  - default
  - name: $LAB_USER
    gecos: Eternal isolated lab operator
    shell: /bin/bash
    groups: [adm, sudo]
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    ssh_authorized_keys:
      - $pubkey
packages:
  - openssh-server
  - nftables
  - iproute2
  - python3
  - curl
  - jq
  - ca-certificates
runcmd:
  - [systemctl, enable, --now, ssh.service]
EOF

    if [[ "$role" == "target" ]]; then
        cat >> "$user_data" <<'EOF'
  - [apt-get, install, -y, docker.io, docker-compose-v2]
  - [systemctl, enable, --now, docker.service]
EOF
    else
        cat >> "$user_data" <<'EOF'
  - [apt-get, install, -y, uidmap, dbus-user-session, slirp4netns, fuse-overlayfs, iptables]
  - [install, -m, "0755", -d, /etc/apt/keyrings]
  - [curl, --fail, --location, --proto, "=https", --proto-redir, "=https", --max-redirs, "5", --output, /etc/apt/keyrings/docker.asc, https://download.docker.com/linux/ubuntu/gpg]
  - [chmod, a+r, /etc/apt/keyrings/docker.asc]
  - |
    cat > /etc/apt/sources.list.d/docker.sources <<'ETERNAL_LAB_DOCKER_SOURCES'
    Types: deb
    URIs: https://download.docker.com/linux/ubuntu
    Suites: resolute
    Components: stable
    Architectures: amd64
    Signed-By: /etc/apt/keyrings/docker.asc
    ETERNAL_LAB_DOCKER_SOURCES
  - [apt-get, update]
  - [apt-get, install, -y, docker-ce, docker-ce-cli, containerd.io, docker-buildx-plugin, docker-compose-plugin, docker-ce-rootless-extras]
  - [systemctl, disable, --now, docker.service, docker.socket]
  - [usermod, --add-subuids, 100000-165535, --add-subgids, 100000-165535, eternal-lab]
  - [loginctl, enable-linger, eternal-lab]
  - [bash, -lc, "runuser -u eternal-lab -- env HOME=/home/eternal-lab XDG_RUNTIME_DIR=/run/user/1000 dockerd-rootless-setuptool.sh install"]
  - [bash, -lc, "runuser -u eternal-lab -- env HOME=/home/eternal-lab XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus systemctl --user enable --now docker.service"]
EOF
    fi

    cat > "$role_dir/meta-data" <<EOF
instance-id: eternal-isolated-$role-v1
local-hostname: $hostname
EOF
    cat > "$role_dir/network-config" <<EOF
version: 2
ethernets:
  lab0:
    match:
      macaddress: "$lab_mac"
    set-name: lab0
    addresses: [$address/24]
  mgmt0:
    match:
      macaddress: "$mgmt_mac"
    dhcp4: true
EOF
    chmod 600 "$user_data" "$role_dir/meta-data" "$role_dir/network-config"
    genisoimage -quiet -output "$role_dir/seed.iso" -volid cidata -joliet -rock \
        "$user_data" "$role_dir/meta-data" "$role_dir/network-config"
    chmod 600 "$role_dir/seed.iso"
    printf '%s\n' "$ssh_port" > "$role_dir/ssh-port"
}

verify_image() {
    local status
    [[ -f "$LAB_ROOT/SHA256SUMS" && -f "$LAB_ROOT/SHA256SUMS.gpg" ]] \
        || fail "Ubuntu checksum files are missing"
    gpg --batch --no-default-keyring --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg \
        --status-fd 1 --verify "$LAB_ROOT/SHA256SUMS.gpg" "$LAB_ROOT/SHA256SUMS" \
        > "$LAB_ROOT/signature-status" 2> "$LAB_ROOT/signature.log" \
        || fail "Ubuntu SHA256SUMS signature verification failed"
    status="$(awk '$2 == "VALIDSIG" {print $3}' "$LAB_ROOT/signature-status")"
    [[ "$status" == "$IMAGE_SIGNING_FINGERPRINT" ]] \
        || fail "Ubuntu cloud-image signing key fingerprint mismatch"
    grep -F "*$IMAGE_NAME" "$LAB_ROOT/SHA256SUMS" \
        | (cd "$LAB_ROOT" && sha256sum --check --status) \
        || fail "Ubuntu cloud image checksum mismatch"
}

create() {
    need_command qemu-system-x86_64
    need_command qemu-img
    need_command genisoimage
    need_command gpg
    need_command curl
    need_command sha256sum
    [[ -r /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg ]] \
        || fail "Ubuntu cloud-image signing keyring is unavailable"
    [[ "$(nproc)" -ge 6 ]] || fail "fewer than 6 host CPUs are available"
    [[ "$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)" -ge 12582912 ]] \
        || fail "less than 12 GiB host memory is available"
    [[ "$(df -Pk "$HOME" | awk 'NR == 2 {print $4}')" -ge 41943040 ]] \
        || fail "less than 40 GiB host disk space is available"
    if [[ -e "$LAB_ROOT" ]]; then
        assert_owned_lab
        [[ ! -e "$LAB_ROOT/target/target.qcow2" && ! -e "$LAB_ROOT/gateway/gateway.qcow2" ]] \
            || fail "Lab disks already exist; use status or reset"
    else
        install -d -m 700 "$LAB_ROOT"
        printf 'owner=%s\nschema=1\n' "$(id -u)" > "$OWNERSHIP_MARKER"
        chmod 600 "$OWNERSHIP_MARKER"
        install -d -m 700 "$LAB_ROOT/target" "$LAB_ROOT/gateway"
    fi

    if [[ ! -f "$LAB_ROOT/SHA256SUMS" ]]; then
        curl --fail --location --proto '=https' --proto-redir '=https' --max-redirs 5 \
            --max-time 120 -o "$LAB_ROOT/SHA256SUMS" "$IMAGE_BASE_URL/SHA256SUMS"
        curl --fail --location --proto '=https' --proto-redir '=https' --max-redirs 5 \
            --max-time 120 -o "$LAB_ROOT/SHA256SUMS.gpg" "$IMAGE_BASE_URL/SHA256SUMS.gpg"
    fi
    if [[ ! -f "$LAB_ROOT/$IMAGE_NAME" ]]; then
        curl --fail --location --proto '=https' --proto-redir '=https' --max-redirs 5 \
            --max-time 1200 --continue-at - -o "$LAB_ROOT/$IMAGE_NAME" \
            "$IMAGE_BASE_URL/$IMAGE_NAME"
    fi
    verify_image

    qemu-img info "$LAB_ROOT/$IMAGE_NAME" > "$LAB_ROOT/base-image-info.txt"
    qemu-img create -f qcow2 -F qcow2 -b "$LAB_ROOT/$IMAGE_NAME" \
        "$LAB_ROOT/target/target.qcow2" 32G >/dev/null
    qemu-img create -f qcow2 -F qcow2 -b "$LAB_ROOT/$IMAGE_NAME" \
        "$LAB_ROOT/gateway/gateway.qcow2" 16G >/dev/null
    ssh-keygen -q -t ed25519 -N "" -C "eternal-isolated-lab" \
        -f "$LAB_ROOT/lab_ed25519"
    chmod 600 "$LAB_ROOT/lab_ed25519"
    write_seed target eternal-target 10.254.253.2 "$TARGET_MAC" "$TARGET_MGMT_MAC" "$TARGET_SSH_PORT"
    write_seed gateway eternal-gateway 10.254.253.3 "$GATEWAY_MAC" "$GATEWAY_MGMT_MAC" "$GATEWAY_SSH_PORT"
    {
        printf 'ubuntu_image=%s\nubuntu_sha256=%s\n' "$IMAGE_NAME" "$IMAGE_SHA256"
        printf 'ubuntu_manifest_url=%s/SHA256SUMS\n' "$IMAGE_BASE_URL"
        printf 'ubuntu_signing_fingerprint=%s\n' "$IMAGE_SIGNING_FINGERPRINT"
        printf 'qemu_version=%s\n' "$(qemu-system-x86_64 --version | head -n 1)"
        printf 'target_vcpus=2\ntarget_ram_mib=%s\ntarget_disk_max_gib=32\n' "$TARGET_RAM_MB"
        printf 'gateway_vcpus=1\ngateway_ram_mib=%s\ngateway_disk_max_gib=16\n' "$GATEWAY_RAM_MB"
        printf 'network=QEMU socket backend; guest-only 10.254.253.0/24; no tap/bridge/host networking\n'
        printf 'management=127.0.0.1:%s,%s; guest egress disabled after bootstrap\n' \
            "$TARGET_SSH_PORT" "$GATEWAY_SSH_PORT"
    } > "$LAB_ROOT/artifacts.txt"
    chmod 600 "$LAB_ROOT/artifacts.txt"
    printf '隔離LabのCloud Image、CoW disks、NoCloud seedを作成しました。\n'
}

qemu_start() {
    local role="$1" mode="$2" pid_file qmp_file log_file disk ram vcpus mac mgmt_mac ssh_port
    local -a net_args mgmt_args
    pid_file="$LAB_ROOT/$role/qemu.pid"
    qmp_file="$LAB_ROOT/$role/qmp.sock"
    log_file="$LAB_ROOT/$role/serial.log"
    disk="$LAB_ROOT/$role/$role.qcow2"
    if [[ "$role" == "target" ]]; then
        ram="$TARGET_RAM_MB"
        vcpus=2
        mac="$TARGET_MAC"
        mgmt_mac="$TARGET_MGMT_MAC"
        ssh_port="$TARGET_SSH_PORT"
        net_args=(-netdev "socket,id=lab,listen=127.0.0.1:$LAB_NETWORK_PORT")
    else
        ram="$GATEWAY_RAM_MB"
        vcpus=1
        mac="$GATEWAY_MAC"
        mgmt_mac="$GATEWAY_MGMT_MAC"
        ssh_port="$GATEWAY_SSH_PORT"
        net_args=(-netdev "socket,id=lab,connect=127.0.0.1:$LAB_NETWORK_PORT")
    fi
    if [[ "$mode" == "bootstrap" ]]; then
        mgmt_args=(-netdev "user,id=mgmt,hostfwd=tcp:127.0.0.1:$ssh_port-:22")
    else
        mgmt_args=(-netdev "user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:$ssh_port-:22")
    fi
    [[ ! -e "$pid_file" ]] || fail "$role QEMU pidfile already exists"
    rm -f -- "$qmp_file"
    qemu-system-x86_64 \
        -name "eternal-isolated-$role" \
        -machine q35,accel=tcg \
        -cpu max \
        -smp "$vcpus" \
        -m "$ram" \
        -drive "if=virtio,format=qcow2,file=$disk" \
        -drive "if=virtio,format=raw,readonly=on,file=$LAB_ROOT/$role/seed.iso" \
        "${net_args[@]}" \
        -device "virtio-net-pci,netdev=lab,mac=$mac" \
        "${mgmt_args[@]}" \
        -device "virtio-net-pci,netdev=mgmt,mac=$mgmt_mac" \
        -display none \
        -serial "file:$log_file" \
        -monitor none \
        -qmp "unix:$qmp_file,server=on,wait=off" \
        -daemonize \
        -pidfile "$pid_file"
}

ssh_guest() {
    local role="$1" command="$2" port
    port="$(cat "$LAB_ROOT/$role/ssh-port")"
    ssh -i "$LAB_ROOT/lab_ed25519" -p "$port" \
        -o BatchMode=yes -o ConnectTimeout=4 -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$LAB_ROOT/known_hosts" \
        "$LAB_USER@127.0.0.1" "$command"
}

wait_for_ssh() {
    local role="$1" attempt
    for attempt in $(seq 1 120); do
        if ssh_guest "$role" "true" >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    printf '%s VM SSH did not become ready; see %s/%s/serial.log\n' \
        "$role" "$LAB_ROOT" "$role" >&2
    return 1
}

qmp_powerdown() {
    local qmp_file="$1"
    python3 - "$qmp_file" <<'PY'
import json
import socket
import sys

client = socket.socket(socket.AF_UNIX)
client.settimeout(5)
client.connect(sys.argv[1])
client.recv(4096)
client.sendall(b'{"execute":"qmp_capabilities"}\r\n')
client.recv(4096)
client.sendall(b'{"execute":"system_powerdown"}\r\n')
client.recv(4096)
client.close()
PY
}

stop_role() {
    local role="$1" pid_file="$LAB_ROOT/$1/qemu.pid" qmp_file="$LAB_ROOT/$1/qmp.sock"
    local pid attempt
    [[ -f "$pid_file" ]] || return 0
    read -r pid < "$pid_file"
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f -- "$pid_file"
        return 0
    fi
    [[ -S "$qmp_file" ]] || fail "$role QMP socket is unavailable; VM left untouched"
    qmp_powerdown "$qmp_file"
    for attempt in $(seq 1 60); do
        if ! kill -0 "$pid" 2>/dev/null; then
            rm -f -- "$pid_file" "$qmp_file"
            return 0
        fi
        sleep 1
    done
    fail "$role did not shut down cleanly after $attempt seconds; no forced termination was attempted"
}

stop() {
    assert_owned_lab
    stop_role gateway
    stop_role target
    printf '隔離VMを正常停止しました。ディスクとArtifact記録は保持しています。\n'
}

bootstrap() {
    local role
    assert_owned_lab
    [[ -f "$LAB_ROOT/target/target.qcow2" && -f "$LAB_ROOT/gateway/gateway.qcow2" ]] \
        || fail "Lab disks are missing; run create first"
    [[ ! -e "$LAB_ROOT/bootstrapped" ]] || return 0
    qemu_start target bootstrap
    qemu_start gateway bootstrap
    for role in target gateway; do
        wait_for_ssh "$role" || fail "$role bootstrap could not be reached"
        ssh_guest "$role" "sudo cloud-init status --wait"
    done
    ssh_guest gateway "/usr/bin/docker pull $CADDY_IMAGE"
    ssh_guest gateway "/usr/bin/docker image inspect $CADDY_IMAGE --format '{{json .RepoDigests}}'"
    {
        printf '[target]\n'
        ssh_guest target "sudo dpkg-query -W -f='\${binary:Package}=\${Version}\\n' openssh-server nftables iproute2 docker.io docker-compose-v2 2>/dev/null || true"
        printf '[gateway]\n'
        ssh_guest gateway "sudo dpkg-query -W -f='\${binary:Package}=\${Version}\\n' openssh-server nftables iproute2 docker-ce docker-ce-cli docker-ce-rootless-extras containerd.io 2>/dev/null || true"
        printf '[guest-kernels]\n'
        ssh_guest target "uname -srv"
        ssh_guest gateway "uname -srv"
    } >> "$LAB_ROOT/artifacts.txt"
    chmod 600 "$LAB_ROOT/artifacts.txt"
    : > "$LAB_ROOT/bootstrapped"
    chmod 600 "$LAB_ROOT/bootstrapped"
    stop_role gateway
    stop_role target
}

import_target_image() {
    assert_owned_lab
    [[ "$#" -eq 1 ]] || fail "import-target-image requires one archive under $LAB_ROOT"
    local archive port image_id
    archive="$(realpath -e "$1")"
    [[ "$archive" == "$LAB_ROOT/"* && -f "$archive" && ! -L "$archive" ]] \
        || fail "artifact archive must be a regular file inside $LAB_ROOT"
    [[ -f "$LAB_ROOT/bootstrapped" ]] || fail "Lab bootstrap has not completed"
    port="$(cat "$LAB_ROOT/target/ssh-port")"
    scp -i "$LAB_ROOT/lab_ed25519" -P "$port" \
        -o BatchMode=yes -o ConnectTimeout=4 -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$LAB_ROOT/known_hosts" \
        "$archive" "$LAB_USER@127.0.0.1:chronos-image.tar"
    ssh_guest target "sudo docker image load --input /home/$LAB_USER/chronos-image.tar"
    image_id="$(ssh_guest target "sudo docker image inspect $CHRONOS_IMAGE_ID --format '{{.Id}}'")"
    [[ "$image_id" == "$CHRONOS_IMAGE_ID" ]] \
        || fail "imported image identity mismatch: received $image_id"
    ssh_guest target "rm -f /home/$LAB_USER/chronos-image.tar"
    printf 'chronos_image_id=%s\nchronos_archive_sha256=%s\n' \
        "$CHRONOS_IMAGE_ID" "$(sha256sum "$archive" | awk '{print $1}')" >> "$LAB_ROOT/artifacts.txt"
    printf 'Pinned ChronosGraph ArtifactをTarget VMにimportし、Image IDを照合しました。\n'
}

start() {
    assert_owned_lab
    [[ -f "$LAB_ROOT/target/target.qcow2" && -f "$LAB_ROOT/gateway/gateway.qcow2" ]] \
        || fail "Lab disks are missing; run create first"
    bootstrap
    qemu_start target isolated
    if ! qemu_start gateway isolated; then
        stop_role target
        return 1
    fi
    wait_for_ssh target || fail "Target VM SSH is unavailable"
    wait_for_ssh gateway || fail "Gateway VM SSH is unavailable"
    printf 'Target/GatewayをTCGで起動しました。外部egressは禁止し、管理SSHは127.0.0.1限定です。\n'
}

status() {
    assert_owned_lab
    local role pid_file pid state
    for role in target gateway; do
        pid_file="$LAB_ROOT/$role/qemu.pid"
        state=STOPPED
        if [[ -f "$pid_file" ]]; then
            read -r pid < "$pid_file"
            if kill -0 "$pid" 2>/dev/null; then
                state=RUNNING
            else
                state=STALE_PIDFILE
            fi
        fi
        printf '%s %s\n' "$role" "$state"
    done
    [[ ! -f "$LAB_ROOT/artifacts.txt" ]] || cat "$LAB_ROOT/artifacts.txt"
}

reset() {
    assert_owned_lab
    stop
    rm -f -- "$LAB_ROOT/bootstrapped" "$LAB_ROOT/known_hosts"
    rm -f -- "$LAB_ROOT/target/target.qcow2" "$LAB_ROOT/gateway/gateway.qcow2"
    qemu-img create -f qcow2 -F qcow2 -b "$LAB_ROOT/$IMAGE_NAME" \
        "$LAB_ROOT/target/target.qcow2" 32G >/dev/null
    qemu-img create -f qcow2 -F qcow2 -b "$LAB_ROOT/$IMAGE_NAME" \
        "$LAB_ROOT/gateway/gateway.qcow2" 16G >/dev/null
    write_seed target eternal-target 10.254.253.2 "$TARGET_MAC" "$TARGET_MGMT_MAC" "$TARGET_SSH_PORT"
    write_seed gateway eternal-gateway 10.254.253.3 "$GATEWAY_MAC" "$GATEWAY_MGMT_MAC" "$GATEWAY_SSH_PORT"
    printf '隔離VM diskを初期状態に戻しました。base imageと鍵は保持しています。\n'
}

ssh_command() {
    assert_owned_lab
    local role="$1"
    shift
    [[ "$role" == "target" || "$role" == "gateway" ]] || fail "role must be target or gateway"
    [[ "$#" -gt 0 ]] || fail "remote command is required"
    ssh_guest "$role" "$*"
}

usage() {
    cat <<'EOF'
Usage: scripts/isolated-lab.sh {create|bootstrap|start|status|ssh|import-target-image|stop|reset}

The QEMU TCG guests use a dedicated socket-connected 10.254.253.0/24 network.
Only bootstrap mode has guest user-network egress. Normal start uses restrict=on.
SSH management forwarding binds only to host loopback ports 22422 and 22423.
EOF
}

main() {
    local action="${1:-}"
    shift || true
    case "$action" in
        create) create ;;
        bootstrap) assert_owned_lab; bootstrap ;;
        start) start ;;
        status) assert_owned_lab; status ;;
        ssh) [[ "$#" -ge 2 ]] || fail "ssh requires role and remote command"; ssh_command "$@" ;;
        import-target-image) import_target_image "$@" ;;
        stop) stop ;;
        reset) reset ;;
        *) usage; exit 2 ;;
    esac
}

main "$@"
