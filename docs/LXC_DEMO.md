# aspire-wg end-to-end demo with LXC containers

A hands-on walkthrough that builds the whole `aspire-wg` setup on **one Linux machine**, using three LXC system containers instead of three VMs. Containers start in seconds, share the host kernel and need a few hundred MB each. At the end a "tester" container opens a real Aspire web site, generated from an Aspire template, running in a "developer" container, through a relay container, over WireGuard. Root is needed to create the containers and bridges; **`aspire-wg` itself runs as an ordinary user** in all of them.

It is the manual version of what the automated tests do. If you only want a pass/fail answer, run those instead (see [Automated version](#automated-version)).

```
  consumer ── awgB ── relay ── awgA ── server ── awgN ══ host NAT ══ internet
 192.168.211.2   .211.1  .210.1   192.168.210.2  .212.2   (.212.1 = host)

  VPN (inside the aspire-wg processes):  server 10.213.0.2 ──▶ relay 10.213.0.1 ◀── consumer 10.213.0.3
```

- **relay**: sits on both segments (`awgA`, `awgB`). It runs `aspire-wg serve`: the hub of the VPN, the port mappings and enrolment.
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
sudo dnf install -y lxc lxc-templates nftables iproute podman golang curl
```

| Tool | Why |
|---|---|
| `lxc` (`lxc-start`, `lxc-attach`, `lxc-wait`, `lxc-destroy`) | the containers |
| `podman` | only to **build** the container root filesystem from a Containerfile; nothing runs under it afterwards |
| `golang` | to build `aspire-wg` |
| `nftables`, `iproute` | the bridges and the NAT rule on the host |
| internet access | the server downloads the Aspire CLI and the template's npm packages |

`aspire-wg` needs no kernel module: WireGuard runs inside the process.

Everything below uses `/var/lib/lxc` as the LXC path (the default) and the bridge/container names `awgA`, `awgB`, `awgN`, `relay`, `server`, `consumer`. Make sure none of them exist yet:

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

All three containers start as copies of one root filesystem: Debian with `iproute2`, `curl` and `ping`, plus Node.js and npm (the Aspire template used in this demo is a TypeScript/React one and needs them). The image definition is in `src/aspire-wg/internal/e2e/image-aspire/Containerfile`. The Aspire CLI itself is **not** baked in; you will install it from aspire.dev inside the server in step 8, exactly as a developer would.

```bash
cd src/aspire-wg/internal/e2e
sudo podman build -t aspire-wg-demo -f image-aspire/Containerfile image-aspire

sudo mkdir -p /var/cache/aspire-wg-demo/rootfs
id=$(sudo podman create aspire-wg-demo /bin/true)
sudo sh -c "podman export $id | tar -x -C /var/cache/aspire-wg-demo/rootfs"
sudo podman rm "$id"

ls /var/cache/aspire-wg-demo/rootfs/usr/bin/node                   # exists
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
  # The ordinary user that runs everything.
  lxc-attach -P /var/lib/lxc -n "$name" -- useradd -m -o -u 1000 aw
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
# the same, as the user
usr() { local n=$1; shift; ct "$n" setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/home/aw "$@"; }
# a long-running command of the user's, logging to /var/log/<tag>.log
bgr() { local n=$1 tag=$2; shift 2; ct "$n" sh -c "setsid setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/home/aw sh -c '$*' >/var/log/$tag.log 2>&1 </dev/null &"; }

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

Initialise the relay. There is no port list: Aspire picks its endpoint ports at random on every run, so the relay lets consumers reach a port only while a server announces that it is sharing it.

```bash
INIT_OUT=$(usr relay aspire-wg init intermediate --endpoint 192.168.250.1:51820)
echo "$INIT_OUT"
RELAY_KEY=$(echo "$INIT_OUT" | sed -n 's/.*public key \(\S*\).*/\1/p')
echo "RELAY_KEY=$RELAY_KEY"
```

The clients pin that key with `--relay-key`. `init` refuses to run twice, so it can never overwrite an existing relay.

Start the relay. `serve` is the whole of it:

```bash
bgr relay serve 'exec aspire-wg serve'
sleep 1
ct relay curl -s -o /dev/null -w '%{http_code}\n' --max-time 2 http://192.168.250.1:51821/
```

Any HTTP status (even 404) means it is answering.

## 8. Install Aspire and create the web site (server)

Everything here runs **inside the `server` container, as the user**. `lxc-attach` gives a minimal environment, so put one in a file:

```bash
cat > /var/lib/lxc/server/rootfs/home/aw/env.sh <<'EOF'
export PATH=/home/aw/.aspire/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
export ASPIRE_CONTAINER_RUNTIME=podman
EOF
sv() { usr server sh -c ". /home/aw/env.sh && $*"; }
```

```bash
sv 'curl -fsSL https://aspire.dev/install.sh -o /tmp/install-aspire.sh && bash /tmp/install-aspire.sh'
sv 'aspire --version'
sv 'cd /home/aw && aspire new aspire-ts-starter -n demo -o /home/aw/demo --non-interactive --nologo --suppress-agent-init --agents none --skills none'
```

## 9. Enrol the server and the consumer

Each invite is single-use. Run the printed command on the machine it is for:

```bash
TOKEN=$(usr relay aspire-wg invite --role server | sed -n 's/.*join \(\S*\) --relay .*/\1/p')
usr server aspire-wg join $TOKEN --relay http://192.168.250.1:51821 --relay-key $RELAY_KEY --name server --mode server

TOKEN=$(usr relay aspire-wg invite --role consumer | sed -n 's/.*join \(\S*\) --relay .*/\1/p')
usr consumer aspire-wg join $TOKEN --relay http://192.168.250.1:51821 --relay-key $RELAY_KEY --name consumer --mode consumer
```

There is nothing to bring up: `expose` and `connect` run the tunnel themselves.

## 10. Run the site and expose it

### 10.1 Start the AppHost

```bash
sv 'cd /home/aw/demo && aspire run --detach --non-interactive --nologo'
sv 'cd /home/aw/demo && aspire describe --non-interactive --nologo'
```

Repeat the second command until the web resources are running and have URLs.

### 10.2 Expose it

```bash
bgr server expose '. /home/aw/env.sh && cd /home/aw/demo && exec aspire-wg expose'
sleep 8
ct server cat /var/log/expose.log
```

It lists what is shared through the VPN, with the ports Aspire chose.

## 11. Open it from the consumer

```bash
bgr consumer connect 'exec aspire-wg connect'
sleep 8
ct consumer cat /var/log/connect.log
```

```
open on this machine:
  127.0.0.1:NNNNN  ->  server:NNNNN
```

Each shared port is open on the consumer's own loopback:

```bash
WEB_PORT=$(ct consumer sed -n 's/.*127\.0\.0\.1:\([0-9]*\) .*/\1/p' /var/log/connect.log | head -1)
ct consumer curl -sS -i --max-time 5 http://127.0.0.1:$WEB_PORT/ | head -20
```

## 12. Verify the security properties

**Nothing needed root.** Every `aspire-wg` process is user 1000 without capabilities, and there is no VPN interface:

```bash
for c in relay server consumer; do
  ct $c sh -c 'for p in $(pgrep -x aspire-wg); do grep -E "^(Uid|CapEff)" /proc/$p/status; done; ip -br link'
done
```

**The segments are still isolated.** The server's underlay address is not reachable from the consumer:

```bash
ct consumer curl -s --max-time 2 http://192.168.210.2:$WEB_PORT/ ; echo "exit $? (expect nonzero)"
```

**The VPN addresses exist only inside `aspire-wg`:**

```bash
ct consumer curl -s --max-time 2 http://10.213.0.2:$WEB_PORT/ ; echo "exit $? (expect nonzero)"
```

**Nothing listens beyond what it must.** The consumer's ports are on loopback, and the server listens on no interface:

```bash
ct consumer ss -ltnp | grep aspire-wg          # only 127.0.0.1
ct server ss -ltnp | grep aspire-wg            # nothing
```

That a modified client can reach no more than `connect` does is checked by the automated tests, with the hostile client in `src/aspire-wg/internal/e2e/probe`.

**Forwards follow the AppHost.** Stop the AppHost the supported way. Never kill its processes or containers: that can hit AppHosts of other projects on the machine.

```bash
sv 'cd /home/aw/demo && aspire stop --non-interactive --nologo'
sleep 10
ct consumer tail -3 /var/log/connect.log                                       # nothing is shared
ct consumer curl -s --max-time 3 http://127.0.0.1:$WEB_PORT/ ; echo "exit $? (expect nonzero)"
```

Start it again (step 10.1) to continue; its ports will be different, and everything follows them.

**Revocation.** The relay admin removes the consumer, and its access ends at once:

```bash
usr relay aspire-wg revoke consumer
sleep 3
usr relay aspire-wg status                       # the consumer peer is gone
```

## 13. Tear down

Stop the AppHost first (if it is running), then remove the containers, bridges, NAT table and sysctl change you made. Only remove what this demo created:

```bash
sv 'cd /home/aw/demo && aspire stop --non-interactive --nologo' 2>/dev/null

for c in consumer server relay; do
  lxc-destroy -P /var/lib/lxc -f -n "$c"
done

nft delete table ip aspire_wg_demo_nat
sysctl -w net.ipv4.ip_forward="$OLD_FWD"

for b in awgN awgB awgA; do ip link delete "$b"; done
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
| Step 6: the consumer **can** reach the server | `awgA`/`awgB` are connected somewhere (a leftover bridge or a host route). Start again from step 13. |
| Step 8: no internet in the server | `ip route` in the server shows `default via 192.168.212.1`? `sysctl net.ipv4.ip_forward` is `1` on the host? `nft list table ip aspire_wg_demo_nat` exists? A firewalld/docker forward policy may drop it. DNS: change `nameserver` in `/var/lib/lxc/server/rootfs/etc/resolv.conf`. |
| `aspire new` hangs | it is waiting on a prompt; make sure `--non-interactive` is there. |
| `aspire run` fails with `Service frontend should have valid address` | `localhost` does not resolve in the container: `/etc/hosts` is missing. `mkct` writes it. |
| `join` is refused | the token was already used or has expired, the relay key or role did not match (nothing is written, by design), or the machine is configured already (`aspire-wg --reset`). |
| `connect` lists nothing | `expose` is not running, the AppHost is not up, or `serve` is not running: read the three logs, and `aspire-wg status` on each machine. |
| Leftover state after an aborted run | `lxc-ls -P /var/lib/lxc`, then step 13. |
