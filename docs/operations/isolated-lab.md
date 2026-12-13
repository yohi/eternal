# Reusable isolated Linux lab

This lab creates two disposable Ubuntu Server 26.04 guests for Host-preparation
and identity-binding tests. It uses the already-installed QEMU TCG emulator,
not KVM, libvirt, Docker-in-Docker, host networking, a TAP device, or a Host
bridge. The fixed-size qcow2 disks are copy-on-write overlays over one
signature-verified Ubuntu cloud image.

The lab is local-only and is not a deployment environment. It has no persistent
service exposure, real credentials, real certificate material, or production
data. The rootful Target Docker daemon and rootless Gateway Docker daemon exist
inside their respective guests. No host Docker socket or Host filesystem is
mounted into either guest.

## Host budget and prerequisites

The script requires QEMU, `qemu-img`, `genisoimage`, GnuPG, curl, OpenSSH, and
at least 6 logical CPUs, 12 GiB available memory, and 40 GiB free disk space.
Current initial allocation is 2 vCPUs / 8 GiB RAM / 32 GiB virtual disk for
Target and 1 vCPU / 2 GiB RAM / 16 GiB virtual disk for Gateway. The Target
allocation accommodates ChronosGraph's 6 GiB runtime memory limit plus guest
overhead. The virtual disk sizes are maxima; qcow2 allocation grows with use.

No Host packages, groups, sudoers, socket permissions, bridges, or firewall
rules are changed. The only download is the official Ubuntu 26.04 cloud image,
whose SHA-256 checksum file is verified against Ubuntu's installed
cloud-image signing keyring before the image is accepted. Bootstrap installs
guest-only packages from Ubuntu's signed archive and Docker's signed APT
repository; installed versions are recorded in the private lab directory.
Bootstrap also pulls the Caddy image pinned by the Host-preparation code.

The first `start` performs the one-time bootstrap. During that step only, the
guests have temporary QEMU user-mode egress for package and pinned Artifact
retrieval. After cloud-init completes, they are shut down and restarted with
QEMU user networking in `restrict=on` mode. During normal lab operation,
Target and Gateway communicate only over the QEMU socket backend on guest
network `10.254.253.0/24`. Host SSH management ports `22422` and `22423` bind
only to `127.0.0.1`; no ports are exposed to the LAN. This management channel
does not enable the Eternal forwarding unit.

## Lifecycle

Run from the repository root:

```bash
scripts/isolated-lab.sh create
scripts/isolated-lab.sh start
scripts/isolated-lab.sh status
scripts/isolated-lab.sh ssh target 'hostnamectl'
scripts/isolated-lab.sh ssh gateway 'ip -j address show'
scripts/isolated-lab.sh stop
```

`create` stores the VM images, private management key, generated NoCloud seed
disks, package/artifact record, and runtime state under
`${XDG_DATA_HOME:-$HOME/.local/share}/eternal-isolated-lab` with owner-only
permissions. None of these files belong in Git. `start` waits for both guests
to accept the loopback-only SSH management connection. `status` reports VM
process state and the Artifact/package record.

The lab has an import operation for the existing, exact ChronosGraph image:

```bash
scripts/isolated-lab.sh import-target-image \
  "$HOME/.local/share/eternal-isolated-lab/chronos-image.tar"
```

The archive must be created from the existing Rootful Docker image ID recorded
in `deployments/ingress/chronos-graph.json` and placed in the private lab
directory. Import checks the resulting image ID before accepting it. Do not
rebuild, retag, or substitute the image; the manifest's image identity is part
of Target Admission.

`reset` stops both VMs and recreates only their two qcow2 overlays from the
verified base image; the base image, management key, and Artifact record are
retained. The script intentionally has no recursive destroy command; preserve
the stopped lab for reuse unless a later, separately approved cleanup explicitly
authorizes deleting its dedicated data directory.

## Acceptance boundary

The first boot and package installation are environmental preparation, not
Host-preparation acceptance. Record actual Target/Gateway hostnames, machine
IDs, IPs, SSH Host Keys, package versions, Artifact IDs, and QEMU process state
before applying the Host plans. Keep all generated identity/admission files
inside the guests and the private lab directory.

The two guests use separate kernels, machine identities, filesystems, SSH host
keys, and network stacks. The Host itself runs QEMU TCG; this is not a
KVM-accelerated performance test. The QEMU socket transport joins only the two
guests and has no Host tap/bridge attachment. The restricted user-mode
management NIC is loopback-forwarded for SSH administration, while guest
egress is disabled after bootstrap.

Never enable Gateway forwarding or the Caddy Origin. The prepared forwarding
unit must remain disabled and inactive. Do not use the lab to connect to
Cloudflare, a production Host, production Docker socket, or a live service.
