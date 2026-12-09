# Self-hosted macOS CI runner (`dockur/macos` on Proxmox KVM)

Pumice CI's `macos-cli` job checks `pumice-cli` and `pumice-cas` across both `x86_64-apple-darwin` and `aarch64-apple-darwin`. By default it runs on GitHub-hosted `macos-latest`, and only for PRs touching CLI, CAS, Proto, or Cargo files.

To route PRs to a self-hosted runner instead of waiting in GitHub's hosted macOS queue, set the repository variable `USE_LOCAL_MACOS_RUNNER=true`.

## Host requirements (`dockur/macos`)

`dockur/macos` requires `x86_64` `/dev/kvm` and `/dev/net/tun` inside Docker.

- **Proxmox LXC.** Use rootful Docker (`dockerd`) and pass `/dev/kvm` through from the PVE host with `pct set <ctid> -dev0 /dev/kvm,mode=0666`. If you do not want to reboot the container, also run `mknod -m 666 /dev/kvm c 10 232` inside it.
- **Proxmox KVM VM.** Set CPU type to `host` with nested KVM enabled if needed. Allocate at least `8 GiB` RAM (`RAM_SIZE: "8G"`) and `80 GiB` disk (`DISK_SIZE: "80G"`).

> **Licensing.** Apple's macOS EULA restricts running macOS to Apple-branded hardware. Use `dockur/macos` only for personal or homelab PR testing, and keep official release builds (`.github/workflows/release.yml`) on GitHub-hosted `macos-latest`.

## 1. Boot `dockur/macos` inside the KVM VM

```yaml
# compose.yaml
services:
  macos:
    image: dockurr/macos
    container_name: pumice-macos-runner
    environment:
      VERSION: "15"
      RAM_SIZE: "8G"
      CPU_CORES: "4"
      DISK_SIZE: "80G"
    devices:
      - /dev/kvm
      - /dev/net/tun
    cap_add:
      - NET_ADMIN
    ports:
      - "127.0.0.1:8006:8006"
    volumes:
      - ./macos-storage:/storage
    restart: unless-stopped
```

Start the container with `docker compose up -d`, forward port `8006` over SSH, and complete the macOS setup wizard at `http://127.0.0.1:8006`.

## 2. Install Xcode CLT, `protoc`, Rust, and GitHub Actions runner (`osx-x64`)

Enable Remote Login in macOS, then run these commands inside the guest in Terminal or over SSH. Because Homebrew dropped Intel (`x86_64`) macOS support, install the official prebuilt `protoc` directly into `/usr/local/bin`:

```bash
xcode-select --install
# Or headlessly via SSH:
# touch /tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress
# sudo softwareupdate -i "Command Line Tools for Xcode-16.4" --verbose

mkdir -p /tmp/protoc && cd /tmp/protoc
curl -fsSL -o protoc.zip https://github.com/protocolbuffers/protobuf/releases/download/v36.2/protoc-36.2-osx-x86_64.zip
unzip -qo protoc.zip
sudo cp bin/protoc /usr/local/bin/protoc
sudo cp -R include/* /usr/local/include/
cd ~ && rm -rf /tmp/protoc

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
source "$HOME/.cargo/env"
rustup target add aarch64-apple-darwin x86_64-apple-darwin

# Download official GitHub Actions macOS x64 runner into ~/actions-runner
mkdir -p ~/actions-runner && cd ~/actions-runner
./config.sh \
  --url https://github.com/pumice-sh/pumice \
  --token "<REGISTRATION_TOKEN>" \
  --name "dev-gtr7-macos-1" \
  --labels "macOS,X64,local" \
  --unattended
printf '%s\n' "$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" > .path
./svc.sh install
./svc.sh start
```

## 3. Enable the opt-in repository variable

After `dev-gtr7-macos-1` shows `Online` under GitHub Runners with labels `self-hosted`, `macOS`, `X64`, and `local`, enable the variable:

```bash
gh variable set USE_LOCAL_MACOS_RUNNER --repo pumice-sh/pumice --body "true"
```

When `USE_LOCAL_MACOS_RUNNER` is `true`, PRs opened by the repo owner route `macos-cli` to `[self-hosted, macOS, local]` to run native `x86_64` tests and `aarch64-apple-darwin` cross-checks. External fork PRs and `release.yml` stay on GitHub-hosted `macos-latest`.
