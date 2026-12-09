# aspire-wg end-to-end demo with LXC containers

A hands-on walkthrough that builds the whole `aspire-wg` setup on **one Linux machine**, using three LXC system containers instead of three VMs. Containers start in seconds, share the host kernel and need a few hundred MB each. At the end a "tester" container opens a real Aspire web site, generated from an Aspire template, running in a "developer" container, through a relay container, over WireGuard.

It is the manual version of what the automated tests do. If you only want a pass/fail answer, run those instead (see [Automated version](#automated-version)).

```
  consumer ── awgB ── relay ── awgA ── server ── awgN ══ host NAT ══ internet
 192.168.211.2   .211.1  .210.1   192.168.210.2  .212.2   (.212.1 = host)

  VPN (WireGuard, 10.88.0.0/24):  server 10.88.0.2 ──▶ relay 10.88.0.1 ◀── consumer 10.88.0.3
```

- **relay**: sits on both segments (`awgA`, `awgB`). It is the hub of the VPN and runs the firewall and the enrolment endpoint.
- **server**: the developer machine. It is on `awgA` only, plus `awgN` for internet access (to download Aspire and the template's npm packages).
- **consumer**: the tester's machine. It is on `awgB` only.
- The two segments are **not connected**. The server and the consumer can reach the relay (through one shared address, `192.168.250.1`, that the relay holds on its loopback) and nothing else. Any traffic between them must go through the VPN.

Contents:

1. [Prerequisites](#1-prerequisites)
2. [Build the aspire-wg binary](#2-build-the-aspire-wg-binary)
3. [Build the container root filesystem](#3-build-the-container-root-filesystem)
4. [Create the bridges and the host NAT](#4-create-the-bridges-and-the-host-nat)
5. [Create and start the containers](#5-create-and-start-the-containers)
6. [Underlay networking](#6-underlay-networking)
7. [Set up the relay](#7-set-up-the-relay)
8. [Install Aspire and create the web site (server)](#8-install-aspire-and-create-the-web-site-server)
9. [Enrol the server and the consumer](#9-enrol-the-server-and-the-consumer)
10. [Run the site and expose it](#10-run-the-site-and-expose-it)
11. [Open it from the consumer](#11-open-it-from-the-consumer)
12. [Verify the security properties](#12-verify-the-security-properties)
13. [Tear down](#13-tear-down)
14. [Automated version](#automated-version)
15. [Troubleshooting](#troubleshooting)

Every command is run **on the host as root** unless it is wrapped in `lxc-attach` (which runs it inside a container). Open a root shell first (`sudo -i`) or prefix commands with `sudo`.

---

## 1. Prerequisites

On the host (Fedora shown; use `apt` equivalents on Debian/Ubuntu):

```bash
sudo dnf install -y lxc lxc-templates wireguard-tools nftables iproute podman golang curl
```

| Tool | Why |
|---|---|
| `lxc` (`lxc-start`, `lxc-attach`, `lxc-wait`, `lxc-destroy`) | the containers |
| `podman` | only to **build** the container root filesystem from a Containerfile; nothing runs under it afterwards |
| `golang` | to build `aspire-wg` |
| `wireguard-tools`, `nftables`, `iproute` | used on the host for checks and the NAT rule |
| internet access | the server downloads the Aspire CLI and the template's npm packages |

Check that the kernel has what the containers need, and load the modules (containers share the host kernel and cannot load modules themselves):

```bash
sudo modprobe wireguard
sudo modprobe nf_tables
lsmod | grep -E '^(wireguard|nf_tables)'
```

Both must be listed. Everything below uses `/var/lib/lxc` as the LXC path (the default) and the bridge/container names `awgA`, `awgB`, `awgN`, `relay`, `server`, `consumer`. Make sure none of them exist yet:

```bash
ip link show awgA awgB awgN 2>&1 | grep -c 'does not exist'      # expect 3
ls /var/lib/lxc                                                    # no relay, server, consumer
```

> **Host firewall.** The server reaches the internet through NAT on the host. A host firewall that drops forwarded traffic (firewalld with default zones, docker's iptables rules) can block it. If step 8 cannot download anything, see [Troubleshooting](#troubleshooting).

## 2. Build the aspire-wg binary

From the repository root:

```bash
cd src/aspire-wg
go test ./...                                       # all suites must be green
CGO_ENABLED=0 go build -o /tmp/aspire-wg ./cmd/aspire-wg
```

`CGO_ENABLED=0` gives a static binary that runs in any container regardless of its libc.

## 3. Build the container root filesystem

All three containers start as copies of one root filesystem: Debian with `wireguard-tools`, `nftables`, `iproute2`, `curl` and `ping`, plus Node.js and npm (the Aspire template used in this demo is a TypeScript/React one and needs them). The image definition is in `src/aspire-wg/internal/e2e/image-aspire/Containerfile`. The Aspire CLI itself is **not** baked in; you will install it from aspire.dev inside the server in step 8, exactly as a developer would.

```bash
cd src/aspire-wg/internal/e2e
sudo podman build -t aspire-wg-demo -f image-aspire/Containerfile image-aspire

sudo mkdir -p /var/cache/aspire-wg-demo/rootfs
id=$(sudo podman create aspire-wg-demo /bin/true)
sudo sh -c "podman export $id | tar -x -C /var/cache/aspire-wg-demo/rootfs"
sudo podman rm "$id"

ls /var/cache/aspire-wg-demo/rootfs/usr/bin/wg                     # exists
```

Build it once; the cache directory is reused for every run of the demo.

## 4. Create the bridges and the host NAT

Each bridge is an address-less private layer-2 segment: the host does not take part in it (except `awgN`, which gets an address so it can be the server's gateway).

```bash
ip link add awgA type bridge && ip link set awgA up        # relay <-> server
ip link add awgB type bridge && ip link set awgB up        # relay <-> consumer
ip link add awgN type bridge && ip link set awgN up        # server <-> host <-> internet

ip addr add 192.168.212.1/24 dev awgN                      # the host is the server's gateway
```

Give the server internet access through the host. This is a private nft table that you remove again in step 13, and a sysctl you restore:

```bash
OLD_FWD=$(sysctl -n net.ipv4.ip_forward); echo "previous ip_forward=$OLD_FWD"
sysctl -w net.ipv4.ip_forward=1

nft -f - <<'EOF'
table ip aspire_wg_demo_nat
delete table ip aspire_wg_demo_nat
table ip aspire_wg_demo_nat {
	chain post { type nat hook postrouting priority srcnat; ip saddr 192.168.212.0/24 oifname != "awgN" masquerade; }
	chain allow { type filter hook forward priority -10; iifname "awgN" accept; oifname "awgN" ct state established,related accept; }
}
EOF
```

## 5. Create and start the containers

A container here is just a directory under `/var/lib/lxc/<name>` with a `config` file and a `rootfs` copy. The configuration makes every NIC a veth on one named bridge, so the containers never touch the host network or `lxcbr0`.

Define a small helper to create one container. It takes the name and then one `bridge=address/prefix` pair per NIC:

```bash
mkct() {
  local name=$1; shift
  local dir=/var/lib/lxc/$name
  [ -e "$dir" ] && { echo "$name already exists, not touching it" >&2; return 1; }
  mkdir -p "$dir/rootfs"
  {
    echo "lxc.uts.name = $name"
    echo "lxc.rootfs.path = dir:$dir/rootfs"
    echo "lxc.arch = linux64"
    echo "lxc.include = /usr/share/lxc/config/common.conf"
    echo "lxc.mount.auto = proc:rw sys:rw"
    echo "lxc.init.cmd = /bin/sleep infinity"
    local i=0 nic
    for nic in "$@"; do
      echo "lxc.net.$i.type = veth"
      echo "lxc.net.$i.link = ${nic%%=*}"
      echo "lxc.net.$i.name = eth$i"
      echo "lxc.net.$i.flags = up"
      echo "lxc.net.$i.ipv4.address = ${nic#*=}"
      i=$((i+1))
    done
  } > "$dir/config"
  cp -a --reflink=auto /var/cache/aspire-wg-demo/rootfs/. "$dir/rootfs"
  install -m 0755 /tmp/aspire-wg "$dir/rootfs/usr/local/bin/aspire-wg"
  # `podman export` leaves out /etc/hosts; without it "localhost" does not resolve
  # and Aspire fails with "Service frontend should have valid address".
  printf '127.0.0.1 localhost %s\n::1 localhost ip6-localhost\n' "$name" > "$dir/rootfs/etc/hosts"
  lxc-start -P /var/lib/lxc -d -n "$name"
  lxc-wait  -P /var/lib/lxc -n "$name" -s RUNNING -t 30
}
```

Create the three machines:

```bash
mkct relay    awgA=192.168.210.1/24 awgB=192.168.211.1/24
mkct server   awgA=192.168.210.2/24 awgN=192.168.212.2/24
mkct consumer awgB=192.168.211.2/24

lxc-ls -P /var/lib/lxc --fancy
```

All three should be `RUNNING`. The container's init is just `sleep infinity`; there is no systemd, no DHCP and no network manager inside. You drive everything with `lxc-attach`. Define a shorthand and test it:

```bash
# in <container> run: sh -c "<script>"
ct() { local n=$1; shift; lxc-attach -P /var/lib/lxc -n "$n" -- "$@"; }

ct relay ip -br addr
ct server ip -br addr
ct consumer aspire-wg 2>&1 | head -3        # prints usage: the binary is in place
```

The server's DNS resolver must point at something that works from inside the container (the container has no resolver of its own):

```bash
echo "nameserver 1.1.1.1" > /var/lib/lxc/server/rootfs/etc/resolv.conf
```

## 6. Underlay networking

The relay answers on **one** address from both segments, `192.168.250.1` (put on its loopback). The server and consumer get a host route to it via the relay's address on their own segment. That mimics a relay with one public IP, without ever connecting `awgA` and `awgB`:

```bash
ct relay    ip addr add 192.168.250.1/32 dev lo
ct server   ip route add 192.168.250.1/32 via 192.168.210.1
ct server   ip route add default via 192.168.212.1             # internet, via the host NAT
ct consumer ip route add 192.168.250.1/32 via 192.168.211.1
```

Check that the segments really are isolated, and that the relay is reachable from both sides:

```bash
ct server   ping -c1 -W1 192.168.211.2   ; echo "server -> consumer: exit $? (expect nonzero)"
ct consumer ping -c1 -W1 192.168.210.2   ; echo "consumer -> server: exit $? (expect nonzero)"
ct consumer ping -c1 -W1 192.168.210.1   ; echo "consumer -> relay's A address: exit $? (expect nonzero)"

ct server   ping -c1 -W2 192.168.250.1   ; echo "server -> relay: exit $? (expect 0)"
ct consumer ping -c1 -W2 192.168.250.1   ; echo "consumer -> relay: exit $? (expect 0)"
```

From here on `192.168.250.1` is "the relay's public address" and is used as `RELAY` below.

## 7. Set up the relay

Initialise the relay. `--ports auto` is deliberate: Aspire picks its endpoint ports at random on every run, so the relay cannot know them in advance. With `auto`, the relay opens a port to consumers only when a server announces that it is forwarding it (and closes it again when the server stops).

```bash
INIT_OUT=$(ct relay aspire-wg init intermediate --endpoint 192.168.250.1:51820 --ports auto)
echo "$INIT_OUT"
RELAY_KEY=$(echo "$INIT_OUT" | sed -n 's/.*public key \(\S*\).*/\1/p')
echo "RELAY_KEY=$RELAY_KEY"
```

The output contains `relay initialised; public key <KEY>`. The clients pin that key with `--relay-key`, so they detect a relay impostor. `init` refuses to run twice, so it can never overwrite an existing relay.

Bring the tunnel up and start the enrolment endpoint:

```bash
ct relay aspire-wg up
ct relay aspire-wg status

# start `serve` in the background inside the relay, logging to a file
ct relay sh -c 'setsid sh -c "exec aspire-wg serve" >/var/log/serve.log 2>&1 </dev/null &'
sleep 1
ct relay curl -s -o /dev/null -w '%{http_code}\n' --max-time 2 http://192.168.250.1:51821/
```

Any HTTP status (even 404/405) means the enrolment endpoint is answering. Look at the firewall the relay installed. Forwarding is dropped by default and consumers may reach servers only:

```bash
ct relay nft list table inet aspire_wg
```

## 8. Install Aspire and create the web site (server)

Everything in this section runs **inside the `server` container**. `lxc-attach` gives a minimal environment, so set one up for the commands below. Put it in a file in the container so it can be sourced in every command:

```bash
cat > /var/lib/lxc/server/rootfs/root/env.sh <<'EOF'
export HOME=/root
export PATH=/root/.aspire/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export ASPIRE_CONTAINER_RUNTIME=podman
EOF
sv() { ct server sh -ec ". /root/env.sh; $*"; }
```

(`ASPIRE_CONTAINER_RUNTIME=podman` follows the project convention. This template starts no containers, so Podman is not needed in the container.)

### 8.1 Check internet access

```bash
sv 'curl -sSf --max-time 20 -o /dev/null https://aspire.dev/install.sh && echo internet ok'
```

If this fails, the NAT in step 4 is not working: see [Troubleshooting](#troubleshooting).

### 8.2 Download and install the Aspire CLI from aspire.dev

```bash
sv 'curl -fsSL --retry 3 https://aspire.dev/install.sh -o /tmp/install-aspire.sh && bash /tmp/install-aspire.sh'
sv 'aspire --version'
```

The installer puts the `aspire` CLI in `~/.aspire/bin` (that is why it is on the `PATH` in `env.sh`). `aspire --version` must print a version number such as `17.0.1`. The installer fetches the **stable** CLI, which can lack flags that a preview build on your host has (for example `aspire stop --wait`), so check `aspire <command> --help` inside the container, not on the host. On later runs, the CLI is already there and this step can be skipped.

### 8.3 See which templates exist

```bash
sv 'aspire new --help'
```

The `Commands:` list at the bottom is the set of templates. At the time of writing:

| Template | What you get |
|---|---|
| `aspire-ts-starter` | Starter app: Express API + React front end, TypeScript AppHost |
| `aspire-py-starter` | FastAPI + React front end |
| `aspire-go-starter` | Go API + React front end, Go AppHost |
| `aspire-empty`, `aspire-ts-empty`, `aspire-go-empty` | An empty AppHost, no web site |

This demo uses **`aspire-ts-starter`**: it needs no .NET SDK, only Node.js (already in the rootfs), and it starts two web endpoints: an API and a front end. Any of the starters works the same way for the rest of the walkthrough.

### 8.4 Create the web site from the template

```bash
sv 'cd /root && aspire new aspire-ts-starter \
      -n demo -o /root/demo \
      --non-interactive --nologo \
      --suppress-agent-init --agents none --skills none'
```

What the flags do:

| Flag | Meaning |
|---|---|
| `aspire-ts-starter` | the template (a sub-command of `aspire new`) |
| `-n demo` | project name |
| `-o /root/demo` | output directory |
| `--non-interactive` | never prompt (nobody is at the keyboard in `lxc-attach`) |
| `--nologo` | no startup banner or telemetry notice |
| `--suppress-agent-init --agents none --skills none` | do not configure AI-agent files in the new project |

Check what was generated:

```bash
sv 'ls /root/demo'
sv 'ls /root/demo/apphost.* '
```

You should see an `apphost.mts` (the AppHost, which describes the resources and how they are wired), plus the API and front-end folders. Nothing is running yet.

## 9. Enrol the server and the consumer

Back on the host. The relay creates one single-use invite per machine and role. The `invite` output contains the whole `join` command; here we extract only the token.

```bash
ENROL=http://192.168.250.1:51821

invite() { ct relay aspire-wg invite --role "$1" --url "$ENROL" | sed -n 's/.*join \([^ ]*\) --relay.*/\1/p'; }

TOK_SERVER=$(invite server)
TOK_CONSUMER=$(invite consumer)
echo "tokens: ${TOK_SERVER:0:8}… ${TOK_CONSUMER:0:8}…"
```

(`invite` defaults to a 15 minute lifetime; pass `--ttl 1h` if you work slowly.) Redeem them. Each client generates its key pair **locally**, sends only the public key, and refuses to continue if the relay's key or the role does not match what was pinned with `--relay-key` and `--mode`:

```bash
ct server   aspire-wg join "$TOK_SERVER"   --relay "$ENROL" --relay-key "$RELAY_KEY" --name server   --mode server
ct consumer aspire-wg join "$TOK_CONSUMER" --relay "$ENROL" --relay-key "$RELAY_KEY" --name consumer --mode consumer
```

Each prints `joined as <name> (<role>) with address 10.88.0.x`. Expect `10.88.0.2` for the server and `10.88.0.3` for the consumer. Bring both tunnels up, and look at the relay:

```bash
ct server   aspire-wg up
ct consumer aspire-wg up

ct relay aspire-wg status          # two peers, both with a recent handshake
ct server   ping -c1 -W3 10.88.0.1 # the relay, over the VPN
ct consumer ping -c1 -W3 10.88.0.1
```

Set the server's VPN address for later use:

```bash
SERVER_VPN=10.88.0.2
```

## 10. Run the site and expose it

### 10.1 Start the AppHost

```bash
sv 'cd /root/demo && aspire run --detach --non-interactive --nologo'
```

The first start installs the template's npm packages, so it takes a while (minutes on a slow connection). `--detach` returns the shell as soon as the AppHost is running. Wait until `aspire describe` lists the web endpoints:

```bash
until sv 'cd /root/demo && aspire describe --format Json --non-interactive --nologo' | grep -q '"http'; do sleep 3; done
sv 'cd /root/demo && aspire describe --non-interactive --nologo'
```

Aspire bound the endpoints to **loopback only**, on **randomly chosen ports**. Confirm this from inside the server and notice what this means: you cannot reach them from any other machine, and you cannot know the ports in advance.

```bash
ct server ss -ltn | grep 127.0.0.1
```

Write down the ports Aspire chose for the front end and for the API; call them `WEB_PORT` and `API_PORT` (they are in the `ss` output and in the `aspire describe` URLs):

```bash
WEB_PORT=<front end port>
API_PORT=<API port>
```

### 10.2 Expose the endpoints on the VPN

`expose` reads `aspire describe`, and for every running `http`/`https` endpoint listens on the server's **VPN address** at the same port and forwards to `127.0.0.1`. Because the relay was initialised with `--ports auto`, the server also announces each port it forwards, so the relay opens exactly those in its firewall.

Run it in the AppHost directory, in the background:

```bash
ct server sh -c '. /root/env.sh; cd /root/demo && setsid sh -c "exec aspire-wg expose --interval 2s" >/var/log/expose.log 2>&1 </dev/null &'
sleep 5
ct server cat /var/log/expose.log
```

Expect something like:

```
exposed on the VPN:
  http://10.88.0.2:<WEB_PORT>  web/http
  http://10.88.0.2:<API_PORT>  api/http
```

Verify that the ports reached the relay, in its state and in its firewall:

```bash
ct relay cat /etc/aspire-wg/state.json                 # the server peer lists its ports
ct relay nft list chain inet aspire_wg forward         # a `tcp dport { … }` rule contains both ports
```

## 11. Open it from the consumer

The consumer has only a command line, so use `curl` (in a real setup this is a browser on the tester's laptop pointed at the same URLs):

```bash
ct consumer curl -sS -i --max-time 5 http://$SERVER_VPN:$WEB_PORT/ | head -15
ct consumer curl -sS    --max-time 5 http://$SERVER_VPN:$WEB_PORT/ | grep -io '<title>[^<]*'
ct consumer curl -sS -o /dev/null -w 'API: %{http_code}\n' --max-time 5 http://$SERVER_VPN:$API_PORT/
```

The front end answers `200` with the template's HTML; the API answers with whatever status its root route returns (any HTTP status shows the path works). The page that the consumer sees is served by an AppHost that listens on loopback on a machine with no route from the consumer other than the VPN.

**With a real browser.** In a real setup the consumer is a laptop with a browser, and the URL is simply `http://10.88.0.2:<WEB_PORT>`. In this lab the consumer is a headless container, so `curl` is the stand-in.

## 12. Verify the security properties

Each of these must hold. They are the properties the relay exists to guarantee.

**The segments are still isolated; only the VPN carries traffic.** The server's underlay address is not reachable from the consumer:

```bash
ct consumer curl -s --max-time 2 http://192.168.210.2:$WEB_PORT/ ; echo "exit $? (expect nonzero)"
```

**Consumers reach only what the server announced.** Any other port on the server's VPN address is blocked by the relay:

```bash
ct consumer curl -s --max-time 2 http://$SERVER_VPN:9/ ; echo "exit $? (expect nonzero)"
```

**The server cannot initiate towards the consumer:**

```bash
ct server ping -c1 -W2 10.88.0.3 ; echo "exit $? (expect nonzero)"
```

**`expose` never listens on a wildcard address:**

```bash
ct server ss -ltn | grep -E '(0\.0\.0\.0|\*|\[::\]):' ; echo "grep exit $? (expect 1: nothing listens on a wildcard)"
```

**Forwards follow the AppHost.** Stop the AppHost the supported way. Never kill its processes or containers: that can hit AppHosts of other projects on the machine.

```bash
sv 'cd /root/demo && aspire stop --non-interactive --nologo'
sleep 6
ct relay cat /etc/aspire-wg/state.json                                        # the server's ports are gone
ct consumer curl -s --max-time 3 http://$SERVER_VPN:$WEB_PORT/ ; echo "exit $? (expect nonzero)"
```

Start it again with `aspire run --detach` (step 10.1) if you want to continue; its ports will be different, and the relay follows them.

**Revocation.** The relay admin removes the consumer, and its access ends at once:

```bash
ct relay aspire-wg revoke consumer
sleep 2
ct consumer curl -s --max-time 3 http://$SERVER_VPN:$WEB_PORT/ ; echo "exit $? (expect nonzero)"
ct relay aspire-wg status                       # the consumer peer is gone
```

## 13. Tear down

Stop the AppHost first (if it is running), then remove the containers, bridges, NAT table and sysctl change you made. Only remove what this demo created:

```bash
sv 'cd /root/demo && aspire stop --non-interactive --nologo' 2>/dev/null

for c in consumer server relay; do
  lxc-destroy -P /var/lib/lxc -f -n "$c"
done

nft delete table ip aspire_wg_demo_nat
sysctl -w net.ipv4.ip_forward="$OLD_FWD"

for b in awgN awgB awgA; do ip link delete "$b"; done

ls /var/lib/lxc                    # no relay, server, consumer
ip link show awgA 2>&1 | tail -1   # does not exist
```

Keep `/var/cache/aspire-wg-demo/rootfs` to make the next run fast, or remove it with `rm -rf /var/cache/aspire-wg-demo` and `podman rmi aspire-wg-demo`.

## Automated version

Everything above is automated in the Go end-to-end tests, which use the same layout (see `src/aspire-wg/internal/lxctest` for the Go helpers that wrap `lxc-*` and `ip link`). They need root, are opt-in and skip themselves otherwise:

```bash
cd src/aspire-wg

# Relay, server and consumer; fake `aspire describe`; no internet needed:
sudo ASPIRE_WG_LXC=1 $(command -v go) test -count=1 -v ./internal/e2e

# The real thing: installs the Aspire CLI from aspire.dev, generates the
# aspire-ts-starter site, runs it, and checks the consumer reaches every
# ephemeral port (several minutes the first time, needs internet):
sudo ASPIRE_WG_LXC=1 ASPIRE_WG_ASPIRE=1 $(command -v go) test -count=1 -v -timeout 30m -run Aspire ./internal/e2e
```

Useful variables: `ASPIRE_WG_LXC_ROOTFS` and `ASPIRE_WG_LXC_ROOTFS_ASPIRE` (use a prepared rootfs instead of building one with podman), `ASPIRE_WG_LXC_CACHE` (where the rootfs is cached, default `/var/cache/aspire-wg-e2e`) and `ASPIRE_WG_DNS` (resolver given to the server container, default `1.1.1.1`).

## Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `lxc-start` fails or the container stays `STOPPED` | `lxc-start -P /var/lib/lxc -n <name> -F -l DEBUG -o /tmp/lxc.log` and read the log. Check that `/usr/share/lxc/config/common.conf` exists (install `lxc-templates`/`lxc`). |
| `aspire-wg up` fails with "Protocol not supported" or "Operation not supported" | the host kernel lacks WireGuard: `sudo modprobe wireguard`. |
| `nft` fails inside the relay | `sudo modprobe nf_tables` on the host; containers cannot load modules. |
| Step 6: the consumer **can** reach the server | `awgA`/`awgB` are connected somewhere (a leftover bridge or a host route). Start again from step 13. |
| Step 8.1: no internet in the server | `ip route` in the server shows `default via 192.168.212.1`? `sysctl net.ipv4.ip_forward` is `1` on the host? `nft list table ip aspire_wg_demo_nat` exists? A firewalld/docker forward policy may drop it: temporarily `sudo firewall-cmd --zone=trusted --add-interface=awgN` (it is not permanent) or add a matching accept rule. DNS: change `nameserver` in `/var/lib/lxc/server/rootfs/etc/resolv.conf`. |
| `aspire new` hangs | it is waiting on a prompt; make sure `--non-interactive` is there. |
| `aspire run` fails with `Service frontend should have valid address` | `localhost` does not resolve in the container: `/etc/hosts` is missing (`ct server getent hosts localhost` prints nothing). `mkct` writes it; add it by hand to an existing container. |
| `aspire run` shows only one endpoint, or none | the npm install is still running; repeat the `until` loop in 10.1. Logs: `ct server sh -c 'ls -t /root/.aspire/logs | head'`. |
| `expose` prints `NOT exposed` | the port could not be bound on `10.88.0.2`. Is the tunnel up (`ct server ip -br addr show wg0`)? |
| `join` is refused | the token was already used or has expired (create a new invite), the relay key or role did not match (nothing is written, by design), or `wg0.conf` already exists (`aspire-wg down` and remove it deliberately). |
| Consumer gets "connection refused" instead of a timeout | the relay let it through but nothing listens: the AppHost stopped, or `expose` is not running. A **timeout** means the relay's firewall dropped it: the port was not announced yet (wait one `expose` interval) or was never an Aspire endpoint. |
| Leftover state after an aborted run | `lxc-ls -P /var/lib/lxc`, then step 13. `mkct` refuses to reuse a name that already exists, on purpose, so it can never overwrite someone else's container. |
