# aspire-wg - exposing Aspire development via VPN

`aspire-wg` lets other machines open the web endpoints of a locally running [.NET Aspire](https://aspire.dev) AppHost over a private [WireGuard](https://www.wireguard.com/) VPN. Nothing is exposed to the public Internet except the relay's WireGuard UDP port and its enrolment port.

Contents:

1. [Problem](#problem)
2. [Idea](#idea)
3. [Modes](#modes)
4. [WireGuard design](#wireguard-design)
5. [What aspire-wg adds beyond plain WireGuard](#what-aspire-wg-adds-beyond-plain-wireguard)
6. [Prerequisites for all hosts](#prerequisites-for-all-hosts)
7. [Setting up the relay](#setting-up-the-relay)
8. [Setting up the server (the developer machine)](#setting-up-the-server-the-developer-machine)
9. [Setting up the consumer](#setting-up-the-consumer)
10. [Day-to-day operation](#day-to-day-operation)
11. [Command reference](#command-reference)
12. [Files and environment](#files-and-environment)
13. [Security considerations](#security-considerations)
14. [Troubleshooting](#troubleshooting)
15. [Limitations and open questions](#limitations-and-open-questions)

---

## Problem

Development happens on one computer, using .NET Aspire as the orchestration engine. Aspire starts the services, containers and dashboard locally and binds them to loopback (`127.0.0.1` / `::1`), usually on ephemeral ports. Another computer on the same LAN cannot reach them, let alone one on another network.

On another computer sits a tester or business person who wants to try new developments as they appear, without waiting for a deployment pipeline.

Neither computer is reachable from the Internet (NAT, corporate firewall, no public IP). Both can only make outbound connections. A third computer with a public IP can relay traffic between them.

## Idea

`aspire-wg` is installed on all three machines. It configures WireGuard so they form one private network, effectively two VPN legs joined at the relay:

```
 developer machine            relay (public IP)           tester's machine
 ┌──────────────────┐        ┌─────────────────┐        ┌──────────────────┐
 │ Aspire AppHost   │        │                 │        │ browser          │
 │ role: server     │──wg───▶│ intermediate    │◀──wg───│ role: consumer   │
 │ 10.88.0.2        │  UDP   │ 10.88.0.1       │  UDP   │ 10.88.0.3        │
 └──────────────────┘        │ :51820 (wg)     │        └──────────────────┘
                             │ :51821 (enrol)  │
                             └─────────────────┘
```

Both clients dial **out** to the relay, so no inbound ports are needed on either client. The relay forwards packets between the two peers, so the tester reaches `http://10.88.0.2:<port>` as if the developer machine were on the same LAN.

## Modes

| Mode | Runs on | Role |
|---|---|---|
| `intermediate` (the relay) | Internet-facing Linux host | Hub of the VPN. Holds the peer list, hands out addresses, hosts the enrolment endpoint and enforces the firewall. Holds no application data. |
| `server` | Developer machine | Joins the VPN and runs `expose`, which publishes the AppHost's loopback HTTP(S) endpoints on its VPN address. |
| `consumer` | Tester's / colleague's machine | Joins the VPN. Needs nothing but a browser afterwards. |

Any number of servers and consumers can join one relay.

## WireGuard design

- **Topology**: hub and spoke. The relay is the hub.
- **Addressing**: one private IPv4 subnet, default `10.88.0.0/24`, interface `wg0`. The relay takes the first host address (`10.88.0.1`); peers get the lowest free address after it. The subnet may be changed at `init` (no smaller than a `/29`).
- **Keys**: each machine generates its own key pair locally. Private keys never leave the machine; only public keys are sent to the relay.
- **Relay config**: one `[Peer]` per client with `AllowedIPs` restricted to that client's `/32`. An `nft` table `inet aspire_wg` is loaded before the interface comes up (`PreUp`) and removed when it goes down, and IP forwarding is enabled (`net.ipv4.ip_forward=1`).
- **Client config**: one `[Peer]` pointing at the relay, with `AllowedIPs` set to the VPN subnet and `PersistentKeepalive = 25` so NAT mappings stay open.
- **Firewall on the relay**: between peers, **a consumer may reach only the TCP ports that a server in the same relay has announced for it**. Everything else between peers is dropped, and removing a grant also stops open connections. On the relay host itself, peers may reach only the enrolment endpoint and ping. Traffic that does not use the VPN interface is left alone.

## What aspire-wg adds beyond plain WireGuard

1. **Config generation**: `wg0.conf` for the relay and for clients is generated from a shared description of the network. Nobody edits peers or `AllowedIPs` by hand.
2. **Enrolment**: the relay admin creates a single-use, time-limited invite token. A new machine redeems it over HTTP, registers its public key and receives its address, the subnet and the relay endpoint. The relay reloads WireGuard without dropping existing tunnels.
3. **Aspire awareness**: `expose` polls `aspire describe` and forwards every running resource's `http`/`https` endpoint from loopback to the same port on the VPN address, following the AppHost as endpoints appear and disappear.
4. **Status**: `aspire-wg status` shows peers, handshake age and transfer counters.
5. **Lifecycle**: `up` and `down` wrap `wg-quick`.
6. **Revocation**: `revoke <name>` removes a peer on the relay immediately.
7. **Session expiry**: a consumer's access ends after an hour without use.

---

# Prerequisites for all hosts

## Software

| Tool | Needed on | Notes |
|---|---|---|
| `aspire-wg` | all three | A single static Go binary. Put it on `PATH`, for example `~/.local/bin` or `/usr/local/bin`. |
| `wg`, `wg-quick` (wireguard-tools) | all three | Used for key generation, bringing the tunnel up/down and `status`. |
| `nft` (nftables) | relay | Installs the firewall rules. |
| `bash` | relay | Used to reload peers without dropping tunnels. |
| `aspire` CLI | server | Used by `expose` to read the AppHost's state. On Linux `~/.aspire/bin/aspire` is used if present, otherwise `aspire` from `PATH`. |

Install WireGuard tools with your package manager, for example `sudo dnf install wireguard-tools nftables` (Fedora) or `sudo apt install wireguard-tools nftables` (Debian/Ubuntu).

## Building

Each push to `main` that passes the build and tests publishes a GitHub release
tagged `build-<commit SHA>`. Its assets include Linux, macOS (`darwin`) and
Windows binaries for both amd64 and arm64. Pull requests build the same targets
without publishing a release. The relay is still Linux-only; macOS and Windows
builds do not imply that the client workflow has been validated on those systems.

From the repository:

```bash
cd src/aspire-wg
go test ./...                    # all suites must be green
go build -o aspire-wg ./cmd/aspire-wg
```

Copy the binary to each host, for example with `scp ./aspire-wg user@host:.local/bin/` (see `src/aspire-wg/deploy2nodes.sh`).

## Privileges

How you run `aspire-wg` depends on the machine:

- **Server and consumer**: keep the state in your own directory with `ASPIRE_WG_DIR` and run `aspire-wg` **without `sudo`**.
- **Relay**: use `sudo` and the default directory `/etc/aspire-wg`.

### Server and consumer: set `ASPIRE_WG_DIR`

Set it once, before `join`, in your shell profile (`~/.bashrc`, or `~/.zshrc` for zsh):

```bash
echo 'export ASPIRE_WG_DIR="$HOME/.aspire-wg"' >> ~/.bashrc
source ~/.bashrc
```

Every `aspire-wg` command must see the same value, including `expose` in another terminal. `join` creates the directory.

| Command | How to run it |
|---|---|
| `join`, `expose` | no root |
| `up`, `down`, `--reset` | no `sudo` in front; `wg-quick` calls `sudo` itself and asks for your password |
| status of the tunnel | `sudo wg show` |

Creating the interface still needs root, so `up` and `down` need a user who may use `sudo`, in a terminal where it can ask for the password. `aspire-wg status` reads the interface without raising its privileges, so it fails with `Operation not permitted` and tells you to run `sudo wg show`.

> **Warning:** `wg-quick` runs the `PreUp`, `PostUp` and `PostDown` commands in `wg0.conf` as root. With the file in your own directory, any program running as you can change it and get root the next time you run `aspire-wg up` or `down`. If that matters on a machine, leave `ASPIRE_WG_DIR` unset and use `sudo` as on the relay. Do not give your user ownership of `/etc/aspire-wg`.

### Ubuntu: bring the tunnel up with `wg-quick`

Ubuntu confines `wg-quick` with an AppArmor profile, `/etc/apparmor.d/wg-quick` (seen on 26.10). It does not let `wg-quick` run `sudo` or use a config outside `/etc/wireguard/`, so `aspire-wg up` and `down` fail on a server or consumer:

```
/usr/bin/wg-quick: line 86: /usr/bin/sudo: Permission denied
```

`sudo aspire-wg up` does not help: then `wg-quick` is refused the config itself, even as root, and the default `/etc/aspire-wg` is refused too:

```
/usr/bin/wg-quick: line 40: /home/you/.aspire-wg/wg0.conf: Permission denied
```

In both cases `up`, `down` and `--reset` print the commands to run instead. `join` and `expose` still work as described, without `sudo`. For the tunnel, copy the config to `/etc/wireguard/` and use `wg-quick` directly:

```bash
sudo ls /etc/wireguard      # check that wg0.conf is not already there
sudo install -m 600 "$ASPIRE_WG_DIR/wg0.conf" /etc/wireguard/wg0.conf
sudo wg-quick up wg0
sudo wg show
```

| Task | Ubuntu command |
|---|---|
| Bring the tunnel up | `sudo wg-quick up wg0` |
| Take the tunnel down | `sudo wg-quick down wg0` |
| Join again | take the tunnel down, `aspire-wg --reset`, `join`, then copy the new config |
| Remove the configuration | take the tunnel down, `aspire-wg --reset`, then `sudo rm /etc/wireguard/wg0.conf` |

Take the tunnel down before `--reset`: `--reset` cannot do it here, and it deletes nothing if that fails. It also does not delete the copy in `/etc/wireguard/`.

These steps are for a server or consumer. A **relay** rewrites its `wg0.conf` on every enrolment and `revoke`, so a copy would go stale. A relay on Ubuntu with this profile has not been tested, and there are no verified steps for it.

The copy is owned by root, so programs running as you cannot change what `wg-quick` runs. Check the file before copying it again; it should contain no `PostUp` or `PostDown` lines.

### macOS: install a newer bash

macOS ships bash 3.2, and `wg-quick` needs bash 4 or newer:

```
wg-quick: Version mismatch: bash 3 detected, when bash 4+ required
```

Install bash and the WireGuard tools with [Homebrew](https://brew.sh):

```bash
brew install bash wireguard-tools
which -a bash       # the Homebrew one must be listed first
bash --version      # 4 or newer
```

`wg-quick` runs with the first `bash` on your `PATH`. If `/bin/bash` comes first, put Homebrew ahead of it. You do not need to change your login shell:

```bash
echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> ~/.zprofile    # Intel Mac: /usr/local/bin/brew
source ~/.zprofile
```

Other differences on macOS:

- The interface is called `utunN`, not `wg0`. Check the tunnel with `sudo wg show`.
- Set `ASPIRE_WG_DIR` in `~/.zshrc`.
- `--reset` always runs `wg-quick down`, so it asks for your password even if the tunnel is already down.

### Moving from `/etc/aspire-wg`

If a server or consumer already joined with `sudo`, remove that configuration first, revoke the old name on the relay, and join again with a new invite:

```bash
sudo aspire-wg --reset     # sudo does not pass ASPIRE_WG_DIR on, so this resets /etc/aspire-wg
```

## Network requirements

| Host | Must allow | Why |
|---|---|---|
| Relay | inbound **UDP 51820** (or the port you chose in `--endpoint`) | WireGuard |
| Relay | inbound **TCP 51821** | Enrolment endpoint (`serve`) |
| Relay | **TCP 51821** on the VPN interface | Servers announce their ports (the relay's own rules allow this) |
| Server, consumer | outbound UDP to the relay | WireGuard tunnel |
| Server, consumer | outbound TCP to the relay's 51821 | One-time enrolment |

Open these in the relay's host firewall and in any cloud security group. Once every machine is enrolled you can close public TCP 51821, but **keep `serve` running**: servers announce their ports to it, and it reapplies the firewall every 30 seconds.

## Information to gather first

- The relay's public DNS name or IP, and the WireGuard port (default `51820`).
- A name for each machine (letters/digits, for example `dev-anna`, `tester-bo`). Names identify peers for `revoke`.

---

# Setting up the relay

The relay is a Linux host with a public IP.

## 1. Initialise

```bash
sudo aspire-wg init intermediate --endpoint relay.example.com:51820
```

- `--endpoint host:port` (required): how clients reach the relay. The port is also the WireGuard listen port.
- `--subnet CIDR` (default `10.88.0.0/24`): the VPN subnet. IPv4, no smaller than `/29`.

There is no port list to configure: the relay opens nothing by itself. `expose` announces the ports it forwards, and consumers may reach exactly those on that server. `--ports auto` is still accepted and changes nothing; fixed port lists were removed.

This creates `/etc/aspire-wg/` containing `private.key`, `wg0.conf`, `network.json` and `state.json` (all mode `0600`) and prints the relay's **public key**:

```
relay initialised; public key <RELAY_PUBLIC_KEY>
start it with: aspire-wg up
```

`init` refuses to run if keys or a config already exist, so it cannot overwrite an existing relay.

## 2. Bring the tunnel up

```bash
sudo aspire-wg up
sudo aspire-wg status
```

This runs `wg-quick up` on the generated `wg0.conf`, which loads the `nft` firewall and enables IP forwarding.

## 3. Start the enrolment endpoint

```bash
sudo aspire-wg serve              # listens on :51821
sudo aspire-wg serve --listen 203.0.113.10:51821   # or a specific address
```

`serve` runs in the foreground; run it in `tmux`, or under systemd if you want it permanent, for example:

```ini
# /etc/systemd/system/aspire-wg-enrol.service
[Unit]
Description=aspire-wg enrolment endpoint
After=network-online.target

[Service]
ExecStart=/usr/local/bin/aspire-wg serve
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Enrolment is **plain HTTP**. That is safe by design: tokens are single-use, only public keys travel, and clients can pin the relay's public key with `--relay-key`, which makes a man-in-the-middle detectable before any configuration is written.

## 4. Invite machines

Create one invite per machine and role:

```bash
sudo aspire-wg invite --role server
sudo aspire-wg invite --role consumer --ttl 1h
```

Options: `--role server|consumer` (required), `--ttl` (default `15m`), `--url` (default `http://<relay host>:51821`). The output is a ready-to-paste command:

```
single-use, valid 15m0s. On the server machine run:

aspire-wg join <TOKEN> --relay http://relay.example.com:51821 --relay-key <RELAY_PUBLIC_KEY> --name <name> --mode server
```

Send it to the person over a channel you trust. Tokens are stored on the relay only as SHA-256 hashes, can be used once, and expire.

## 5. Revoke

```bash
sudo aspire-wg revoke tester-bo
```

The peer is removed from `wg0.conf` and the running interface is updated in place, without dropping other tunnels. To give someone access again, issue a new invite.

### Consumer sessions

A consumer's access lasts while it is used and **ends after an hour without traffic**. Its tunnel stays up and it stays a member; requests just time out. Renew it on the relay:

```bash
sudo aspire-wg activate tester-bo      # add --relay-id <ID> if there are several relays
```

- Joining starts the first session, so a new consumer needs no `activate`.
- Any traffic to a shared port extends the hour, including an idle browser tab that keeps polling.
- A session belongs to the machine, so one renewal covers every relay it is a consumer in.
- Servers do not expire.
- Sessions live only in the relay's kernel. **After a reboot of the relay, or `down` and `up`, every consumer needs `activate`.**

Until FolkID sign-in can renew sessions, this is a manual step for the relay operator.

---

## 6. Several relays (one per team or project)

One relay host can hold several **relays**: isolated groups that cannot reach each other. `init` creates one called `default`; with only that one, nothing below is needed.

```bash
sudo aspire-wg relay create "shop"                       # prints the new relay's ID
sudo aspire-wg relay list                                # IDs, members, addresses and announced ports
sudo aspire-wg invite --relay-id <ID> --role consumer    # --relay-id is required once there are several
sudo aspire-wg revoke --relay-id <ID> <name>
sudo aspire-wg relay delete <ID>                         # its members lose access at once
```

A machine that is already enrolled joins another relay by running the `join` command from the new invite, **with its tunnel up**. Its key, address and configuration stay the same, and the request goes through the tunnel. The role can differ between relays.

A server in several relays shares each AppHost in one of them, with one `expose` per AppHost:

```bash
aspire-wg expose --relay-id <ID> --apphost ./shop/AppHost
```

## 7. The agent: letting another service manage relays

A web service should not run as root to change relays. `agent` offers it a narrow interface on a unix socket, usable by **one local user only**:

```bash
sudo aspire-wg agent --allow-user relay-api    # socket: /run/aspire-wg/agent.sock
```

The tunnel must be up, and `serve` should be running for port announcements. The agent knows nothing about people: the service decides who may do what, and **can give itself access to any relay it created**.

It can only see and change **relays it created**. Relays you make on the command line are out of its reach, and `relay list` marks the agent's with `(agent)`.

HTTP with JSON bodies. Devices are named by public key, and every change can safely be repeated:

| Request | Body | Answer |
|---|---|---|
| `GET /v1/relays` | | `{"relays":[{"id","label"}]}` |
| `PUT /v1/relays/{id}` | `{"label"}` | 204. `{id}` is a UUID you choose. |
| `DELETE /v1/relays/{id}` | | 204 |
| `GET /v1/relays/{id}/devices` | | `{"devices":[{"public_key","name","role","address","ports","session_seconds"}]}` |
| `PUT /v1/relays/{id}/devices` | `{"public_key","name","role"}` | `{"address","role","subnet","endpoint","relay_public_key"}` |
| `DELETE /v1/relays/{id}/devices` | `{"public_key"}` | 204 |
| `PUT /v1/sessions` | `{"public_key"}` | 204. Consumers only. |

Errors: 400 bad input, 403 not the agent's relay or a command-line key, 404 not found, 409 name taken or already a member, 500 the change could not be applied (repeat the request).

- Adding a device does **not** start a session; ask for one with `PUT /v1/sessions`.
- A session belongs to the machine, so starting one also renews it in any command-line relay that machine is a consumer in.
- A key enrolled with `join` on the command line cannot be added through the agent (403). Public keys are not secret, and adding one would let the service give that machine new sessions.

## 8. Joining through the relay API

Where the relay is run as a service, people sign in with FolkID instead of receiving invite tokens. Nobody needs a shell on the relay host.

```bash
# The developer, sharing this machine in a relay they made:
sudo aspire-wg login --relay-api https://relay.example          # lists your relays and their IDs
sudo aspire-wg join  --relay-api https://relay.example --relay ID --mode server --name devbox

# Someone invited, with the link the developer sent:
sudo aspire-wg join 'https://relay.example/join#CODE' --relay-api https://relay.example --name laptop
sudo aspire-wg up

# Later, when the hour has ended:
sudo aspire-wg renew --relay-api https://relay.example
```

- Each command prints a sign-in page. Open it **in a browser on the same machine**: it ends at a port on `127.0.0.1`. On a machine without a browser, forward that port with `ssh -L PORT:127.0.0.1:PORT` (the port is in the address, after `redirect_uri=`).
- Enrolling and renewing need a new FolkID sign-in each time. A consumer's hour of access starts with it.
- The private key is made on the machine and never sent.
- `renew` starts a new hour for this machine only, and needs you to be its owner.
- Removing takes effect at once, open connections included. It, and making relays and join links, is done in the relay service and not yet possible from here.

# Setting up the server (the developer machine)

The server is the machine running the Aspire AppHost.

## 1. Join the VPN

First [set `ASPIRE_WG_DIR`](#server-and-consumer-set-aspire_wg_dir). Then run the command printed by `invite --role server`, filling in a name, without `sudo`:

```bash
aspire-wg join <TOKEN> \
  --relay http://relay.example.com:51821 \
  --relay-key <RELAY_PUBLIC_KEY> \
  --name dev-anna \
  --mode server
```

What happens:

1. A key pair is generated locally.
2. The public key and name are sent to the relay together with the token.
3. The relay replies with your address, the subnet and its endpoint.
4. If `--relay-key` or `--mode` does not match what the relay answered, **nothing is written** and the command fails.
5. `private.key` and `wg0.conf` are written to `$ASPIRE_WG_DIR` (mode `0600`).
6. On a server, the VPN address is also written to `vpn-address` (mode `0644`), and the directory is made searchable (not listable) by other users, so that `expose` can run without root.

```
joined as dev-anna (server) with address 10.88.0.2
bring the tunnel up with: aspire-wg up
```

`join` refuses to overwrite an existing `wg0.conf`. To re-join, run `aspire-wg --reset` and use a fresh invite.

## 2. Bring the tunnel up

```bash
aspire-wg up      # wg-quick asks for your sudo password
sudo wg show
```

On Ubuntu, [use `wg-quick` instead](#ubuntu-bring-the-tunnel-up-with-wg-quick).

Expect a recent handshake with the relay. The tunnel persists until `aspire-wg down`.

## 3. Start the AppHost

As the project instructions require, Aspire uses **Podman**:

```bash
ASPIRE_CONTAINER_RUNTIME=podman aspire run --detach
aspire describe          # shows resources, state and URLs
```

Stop it with `aspire stop` when you are done. Do not stop it by killing processes or containers.

## 4. Expose the endpoints

```bash
aspire-wg expose
```

`expose` polls `aspire describe --format Json` every 5 seconds and, for each running resource's `http`/`https` URL, listens on **your VPN address** at the same port and forwards the traffic to `127.0.0.1`. Example output:

```
exposed on the VPN:
  http://10.88.0.2:17000  aspire-dashboard/http
  https://10.88.0.2:7123  web/https (certificate is issued for localhost)
```

Options:

- `--apphost PATH`: the AppHost file or directory, if `aspire` cannot find it from the working directory.
- `--interval 5s`: polling interval.
- `--bind ADDR`: listen on a specific address instead of this machine's VPN address. Must be a specific address; wildcards (`0.0.0.0`, `::`) are refused.
- `--relay URL`: where to announce the exposed ports (default `http://<relay VPN address>:51821`).

Behaviour to know:

- Forwards **follow the AppHost**: opened as endpoints appear, closed as they disappear. If a poll fails, current forwards stay in place and a warning is printed once.
- A port that cannot be bound is reported as `NOT exposed` with the reason.
- Only resource name, scheme and port are kept from the describe output. URLs, tokens and environment variables are never read or printed.
- The tunnel must be up first, because the VPN address has to exist locally to be bound.
- Run `expose` in the directory of the AppHost, or pass `--apphost`.
- Run it as the user who runs the AppHost, without `sudo`. It needs the same `ASPIRE_WG_DIR` as `join`.
- A server that joined with an earlier version has no `vpn-address` file. Pass both addresses, `aspire-wg expose --bind 10.88.0.2 --relay http://10.88.0.1:51821` (use your own), or join again with a new invite.
- Stop it with Ctrl+C. Forwards are closed.

Tell the tester the printed URLs.

---

# Setting up the consumer

## 1. Join the VPN

First [set `ASPIRE_WG_DIR`](#server-and-consumer-set-aspire_wg_dir). Then run the command printed by `invite --role consumer`, without `sudo`:

```bash
aspire-wg join <TOKEN> \
  --relay http://relay.example.com:51821 \
  --relay-key <RELAY_PUBLIC_KEY> \
  --name tester-bo \
  --mode consumer

aspire-wg up      # wg-quick asks for your sudo password
sudo wg show
```

On Ubuntu, replace `aspire-wg up` with [the `wg-quick` steps](#ubuntu-bring-the-tunnel-up-with-wg-quick).

## 2. Open the application

With the developer's `expose` running, open the URLs in a browser, for example `http://10.88.0.2:17000` for the Aspire dashboard.

Only TCP traffic to **ports announced by servers** passes the relay. You cannot reach other consumers or the relay's own services through the tunnel.

For `https` endpoints the certificate is issued for `localhost`, so the browser warns about a name mismatch. Accept the warning for the development certificate, or prefer the `http` endpoint where one exists.

## 3. Leave

```bash
aspire-wg down
```

---

# Day-to-day operation

On an Ubuntu server or consumer, use [`sudo wg-quick up wg0` and `down wg0`](#ubuntu-bring-the-tunnel-up-with-wg-quick) in place of `aspire-wg up` and `down`.

| Task | Where | Command |
|---|---|---|
| Start working | dev machine | `aspire-wg up`, `ASPIRE_CONTAINER_RUNTIME=podman aspire run --detach`, `aspire-wg expose` |
| Check connectivity | server, consumer | `sudo wg show` |
| Check connectivity | relay | `sudo aspire-wg status` |
| Stop sharing | dev machine | Ctrl+C `expose`, `aspire stop`, `aspire-wg down` |
| Add a tester | relay | `sudo aspire-wg invite --role consumer` |
| Remove a tester | relay | `sudo aspire-wg revoke <name>` |
| Let an idle tester back in | relay | `sudo aspire-wg activate <name>` |

`status` output per peer:

```
peer <public key>
  allowed 10.88.0.2/32, endpoint 198.51.100.7:41234
  handshake 12s ago, rx 3.4 KiB, tx 18.0 KiB
```

`no handshake` means the peer has not connected yet. Private keys are never printed.

---

# Command reference

```
aspire-wg init intermediate --endpoint host:port [--subnet CIDR]
aspire-wg relay create <label> | list | delete <id>
aspire-wg invite [--relay-id ID] --role server|consumer [--ttl 15m] [--url http://host:51821]
aspire-wg serve [--listen :51821]
aspire-wg agent --allow-user NAME|UID [--socket PATH]
aspire-wg login --relay-api URL
aspire-wg renew --relay-api URL
aspire-wg join LINK-OR-CODE --relay-api URL [--name NAME]
aspire-wg join --relay-api URL --relay ID --mode server|consumer [--name NAME]
aspire-wg join <token> --relay URL --name NAME [--relay-key KEY] [--mode server|consumer]
aspire-wg expose [--relay-id ID] [--apphost PATH] [--interval 5s] [--bind ADDR] [--relay URL]
aspire-wg revoke [--relay-id ID] <name>
aspire-wg activate [--relay-id ID] <name>
aspire-wg up | down | status
aspire-wg --reset
```

| Command | Runs on | Purpose |
|---|---|---|
| `init intermediate` | relay | Create keys, network description, empty peer list and `wg0.conf`. Refuses to overwrite. |
| `invite` | relay | Create a single-use token and print the matching `join` command. |
| `serve` | relay | Run the enrolment endpoint (`POST /v1/join`). |
| `agent` | relay | Let one local user manage relays of its own, over a unix socket. |
| `login` | server, consumer | Sign in to the relay API and list your relays. |
| `renew` | consumer | Sign in and start this machine's hour of access again. |
| `revoke` | relay | Remove a peer and reload WireGuard. |
| `activate` | relay | Renew a consumer's session. Needs the tunnel up. |
| `join` | server, consumer | Generate keys, redeem a token, write `wg0.conf`. `<token>` must come first. `--name` defaults to the hostname. |
| `expose` | server | Publish AppHost endpoints on the VPN address. |
| `up`, `down` | all | `wg-quick up/down` on `wg0.conf`. |
| `status` | all | Peers, handshake age, transfer counters. |
| `--reset` | all | Take the tunnel down and delete this machine's configuration (see below). |

# Files and environment

State lives in `/etc/aspire-wg` on the relay, and in the directory named by `ASPIRE_WG_DIR` on servers and consumers (see [Privileges](#privileges)):

| File | On | Content |
|---|---|---|
| `private.key` | all | This machine's WireGuard private key. Never copy it. |
| `wg0.conf` | all | Generated WireGuard configuration. Rewritten by the relay when peers change. |
| `vpn-address` | server | This machine's VPN address and mask. Not secret. |
| `network.json` | relay | Subnet, endpoint, listen port, relay public key, `serve` port. |
| `state.json` | relay | Devices, relays, memberships and hashed invites (file-locked). |
| `state.json.v1` | relay | Copy of the old `state.json`, written when upgrading. |

**Upgrading a relay:** stop `serve`, replace the binary and start `serve` again. It converts `state.json`, rewrites `wg0.conf` and replaces the firewall on the running tunnel, so start it before the next `aspire-wg up`. A relay set up with a fixed `--ports` list, or without `--ports`, now opens only announced ports. An older `serve` that is left running can no longer read the state. To go back, stop `serve`, restore the old binary and copy `state.json.v1` over `state.json`; anything changed since the upgrade is lost.

**Consumers that joined before sessions existed have none**, so they lose access at the upgrade until you run `activate` for each.

All files are written with mode `0600`, except `vpn-address` (`0644`).

## Removing the configuration

```bash
aspire-wg --reset          # server, consumer
sudo aspire-wg --reset     # relay
```

`--reset` takes the tunnel down if it is up, then deletes the files above, including temporary and lock files, and the directory itself. It **does not ask for confirmation** and cannot be undone.

- A directory that holds other files is kept, and so are those files.
- If the tunnel cannot be taken down, nothing is deleted.
- On a server or consumer, run it without `sudo`: `sudo` drops `ASPIRE_WG_DIR`, so the default directory would be reset instead.
- On a server or consumer, the relay still lists the machine: run `sudo aspire-wg revoke <name>` there. Join again with a new invite.
- On the relay, it deletes the relay's keys and peer list. Every machine has to be enrolled again.
- Stop `serve` and `expose` first. The binary and the Aspire installation are not touched.

---

# Security considerations

- WireGuard authenticates and encrypts everything between peers. The relay is the router, so treat it as trusted infrastructure.
- Aspire dashboards and services are often unauthenticated in development. **The VPN is then the only access control.** Give each person their own key (one invite per machine), revoke when finished. A consumer's session ending limits how long an unused machine keeps access; it does not protect against someone who is using a stolen key.
- Default-deny between peers: consumers reach only announced ports, and only while their session lasts; nothing can initiate connections to consumers. If the relay cannot apply its state, it closes all access and retries.
- `expose` never listens on a wildcard address, always forwards to `127.0.0.1`, and never reads secrets from the describe output.
- Enrolment is plain HTTP. Always pass `--relay-key` and `--mode` (the `invite` output includes both), and keep token lifetimes short. Tokens are single-use and stored hashed.
- Only the relay's UDP WireGuard port and TCP enrolment port face the Internet.

# Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `not a relay (run aspire-wg init intermediate first)` | You ran a relay command on a machine without `network.json`, or `ASPIRE_WG_DIR` differs from the one used at `init`. |
| `init: ... already initialised; refusing to overwrite keys` | Intentional. Use the existing relay, or remove the directory deliberately if you really want a new one. |
| `join: ... does not match --relay-key` | The responder is not the relay you expect. Check the endpoint and the key; do not proceed. |
| `join: invite is for role "x", not "y"` | Wrong invite for this machine. Ask for a new one with the right `--role`. |
| `join` fails with an invalid/expired token | Tokens are single-use and expire (default 15 min). Issue a new one. |
| `join: ... wg0.conf already exists` | This machine already joined. `down` and remove the old config deliberately, then re-join. |
| `wg-quick`: `/usr/bin/sudo: Permission denied`, or `wg0.conf: Permission denied` | Ubuntu's AppArmor profile. See [Ubuntu](#ubuntu-bring-the-tunnel-up-with-wg-quick). |
| `wg-quick: Version mismatch: bash 3 detected` | macOS ships an old bash. See [macOS](#macos-install-a-newer-bash). |
| `status`: `Operation not permitted` | On a server or consumer, use `sudo wg show`. |
| `no configuration in /etc/aspire-wg (run init or join first)` | `ASPIRE_WG_DIR` is not set in this shell, or you ran the command with `sudo`. |
| `status` shows `no handshake` | UDP 51820 is blocked, the endpoint is wrong, or `up` has not been run on the relay. |
| Consumer could open a URL earlier, and now it times out | Its session ended: run `sudo aspire-wg activate <name>` on the relay. |
| Consumer cannot open a URL | Are `expose` and the relay's `serve` running? Is the port listed (`sudo nft list set inet aspire_wg access`)? `status` on both sides should show recent handshakes. A warning in the `serve` log means access is closed until the problem is fixed. |
| `expose: --bind must be a specific address` | Wildcards are refused on purpose. |
| `expose: no VPN address` | Run `join` first. If this server joined with an earlier version, pass `--bind <vpn address>` and `--relay http://<relay VPN address>:51821`. |
| `warning: could not read AppHost state` | `aspire describe` failed (AppHost not running, or wrong directory). Existing forwards are kept; pass `--apphost`. |
| `port N NOT exposed` | The port is already in use on the VPN address. |
| Browser warns on `https` | Certificate is for `localhost`; accept it for development. |

# Limitations and open questions

Decisions recorded from the design phase, and what the tool does today:

- **Relay function**: it forwards packets at the WireGuard level. HTTP termination (a reverse proxy with friendly hostnames and TLS) is a wanted extension and is **not implemented**; use the VPN addresses and ports.
- **Multiple consumers and developers**: supported. Each relay is isolated from the others; see [several relays](#6-several-relays-one-per-team-or-project).
- **Platforms**: the relay is Linux only. Clients rely on `wg` and `wg-quick`. Clients are described for Linux and macOS; the macOS steps have not been tested end to end.
- **Hostnames**: a DNS record pointing to the relay's fixed IP is used for `--endpoint`. Names such as `dashboard.aspire.example` for services inside the VPN are not provided; use `/etc/hosts` on consumers if wanted.
- **IPv4 only** subnets; consumers reach TCP ports only.
- **Direct peer-to-peer** (relay only as rendezvous) is a possible future optimisation.

Everything in this guide is covered by behaviour in `src/aspire-wg/`; run `go test ./...` there to verify your build.
