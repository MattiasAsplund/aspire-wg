# aspire-wg - exposing Aspire development via VPN

`aspire-wg` lets other machines open the web endpoints of a locally running [.NET Aspire](https://aspire.dev) AppHost over a private [WireGuard](https://www.wireguard.com/) VPN.

**Nothing needs root.** WireGuard runs inside the `aspire-wg` process: there is no network interface, no route, no firewall rule and nothing to install besides the binary. The VPN carries port mappings only. Nothing is exposed to the public Internet except the relay's WireGuard UDP port and its enrolment port.

Contents:

1. [Problem](#problem)
2. [Idea](#idea)
3. [Who can reach what](#who-can-reach-what)
4. [Prerequisites](#prerequisites)
5. [Setting up the relay](#setting-up-the-relay)
6. [Setting up the server (the developer machine)](#setting-up-the-server-the-developer-machine)
7. [Setting up the consumer](#setting-up-the-consumer)
8. [Day-to-day operation](#day-to-day-operation)
9. [Command reference](#command-reference)
10. [Files and environment](#files-and-environment)
11. [Moving from a version that needed root](#moving-from-a-version-that-needed-root)
12. [Security considerations](#security-considerations)
13. [Troubleshooting](#troubleshooting)
14. [Limitations](#limitations)

---

## Problem

Development happens on one computer, using .NET Aspire as the orchestration engine. Aspire starts the services, containers and dashboard locally and binds them to loopback (`127.0.0.1` / `::1`), usually on ephemeral ports. Another computer cannot reach them.

On another computer sits a tester or business person who wants to try new developments as they appear, without waiting for a deployment pipeline.

Neither computer is reachable from the Internet (NAT, corporate firewall, no public IP). Both can only make outbound connections. A third computer with a public IP can relay traffic between them.

## Idea

```
 developer machine              relay (public IP)              tester's machine
 ┌──────────────────┐          ┌──────────────────┐          ┌──────────────────────┐
 │ Aspire AppHost   │          │                  │          │ browser              │
 │  127.0.0.1:PORT  │          │ aspire-wg serve  │          │  127.0.0.1:PORT      │
 │ aspire-wg expose │──tunnel─▶│                  │◀──tunnel─│ aspire-wg connect    │
 │ 10.213.0.2       │   UDP    │ 10.213.0.1       │   UDP    │ 10.213.0.3           │
 └──────────────────┘          │ :51820 UDP (wg)  │          └──────────────────────┘
                               │ :51821 TCP       │
                               └──────────────────┘
```

Both clients dial **out** to the relay. The addresses `10.213.0.x` exist only inside the `aspire-wg` processes; no other program on any of the machines can use them.

| Machine | Command that runs | What it does |
|---|---|---|
| Relay | `serve` | Hub of the VPN. Holds the peer list, hands out addresses, and passes connections on to announced ports, and to nothing else. |
| Server (developer) | `expose` | Accepts connections from the relay and forwards them to the AppHost's loopback ports. |
| Consumer (tester) | `connect` | Opens a port on `127.0.0.1` for every port shared with this machine. |

A tunnel exists exactly while `serve`, `expose` or `connect` is running.

## Who can reach what

- A consumer reaches **the TCP ports that a server in the same relay has announced**, and only while its session lasts. The relay checks every connection: it must name the address and port of such a grant exactly. It cannot name a hostname, another machine, the relay host or anything on the relay's network.
- There is **no packet forwarding** between peers. A modified client, or one using the key with other WireGuard software, gets no further than `connect` does.
- A server cannot connect to anyone. It accepts connections from the relay only.
- Removing a grant (revoke, delete, expiry, `expose` stopping) **closes open connections** within about a second.
- On the relay host, peers reach nothing but `aspire-wg` itself.

---

# Prerequisites

| | Needed on | Notes |
|---|---|---|
| `aspire-wg` | all three | A single static Go binary. Put it on `PATH`, for example `~/.local/bin`. |
| `aspire` CLI | server | Used by `expose` to read the AppHost's state. `~/.aspire/bin/aspire` is used if present, otherwise `aspire` from `PATH`. |

No WireGuard tools, no `nft`, no kernel module, no `sudo`.

## Building

Each push to `main` that passes the build and tests publishes a GitHub release tagged `build-<commit SHA>`, with Linux, macOS (`darwin`) and Windows binaries for amd64 and arm64. Only Linux has been tested.

From the repository:

```bash
cd src/aspire-wg
go test ./...                    # all suites must be green
go build -o aspire-wg ./cmd/aspire-wg
```

## Network requirements

| Host | Must allow | Why |
|---|---|---|
| Relay | inbound **UDP 51820** (or the port in `--endpoint`) | WireGuard |
| Relay | inbound **TCP 51821** | Enrolment (`serve`) |
| Server, consumer | outbound UDP to the relay | WireGuard tunnel |
| Server, consumer | outbound TCP to the relay's 51821 | One-time enrolment |

Once every machine is enrolled you can close public TCP 51821. Port announcements and everything else then travel inside the tunnel.

---

# Setting up the relay

The relay is a Linux host with a public IP. Run it as an ordinary user, preferably one that does nothing else.

## 1. Initialise

```bash
aspire-wg init intermediate --endpoint relay.example.com:51820
```

- `--endpoint host:port` (required): how clients reach the relay. The port is also the UDP listen port.
- `--subnet CIDR` (default `10.213.0.0/24`): the VPN addresses. IPv4, no smaller than `/29`. Since the addresses stay inside `aspire-wg`, they cannot collide with a machine's own networks.

This writes the keys and state to the [configuration directory](#files-and-environment) and prints the relay's **public key**. `init` refuses to overwrite an existing relay.

## 2. Run it

```bash
aspire-wg serve                                    # enrolment on :51821
aspire-wg serve --listen 203.0.113.10:51821        # or a specific address
```

`serve` is the relay: without it there is no VPN. To keep it running, use a systemd **user** unit:

```ini
# ~/.config/systemd/user/aspire-wg.service
[Unit]
Description=aspire-wg relay

[Service]
ExecStart=%h/.local/bin/aspire-wg serve
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now aspire-wg
loginctl enable-linger "$USER"      # keep it running when logged out; may need an administrator
```

Commands that change the relay (`invite`, `revoke`, `activate`, `relay`) can be run while `serve` runs; it follows within a second.

## 3. Invite machines

```bash
aspire-wg invite --role server
aspire-wg invite --role consumer --ttl 1h
```

Options: `--role server|consumer` (required), `--ttl` (default `15m`), `--url` (default `http://<relay host>:51821`). The output is a ready-to-paste command. Tokens are single-use, expire, and are stored only as SHA-256 hashes. Send the command over a channel you trust.

Enrolment is **plain HTTP**. Tokens are single-use, only public keys travel, and clients pin the relay's public key with `--relay-key`, so a man-in-the-middle is detected before any configuration is written.

## 4. Revoke, and consumer sessions

```bash
aspire-wg revoke tester-bo
```

A consumer's access **ends after an hour without use**. It stays a member; connections are refused. Renew it on the relay:

```bash
aspire-wg activate tester-bo
```

- Joining starts the first session.
- Any traffic to a shared port extends the hour, including a browser tab that keeps polling.
- A session belongs to the machine, so one renewal covers every relay it is a consumer in.
- Servers do not expire.
- Sessions survive a restart of `serve` and of the relay host.

## 5. Several relays (one per team or project)

One relay host can hold several **relays**: isolated groups that cannot reach each other. `init` creates one called `default`.

```bash
aspire-wg relay create "shop"                       # prints the new relay's ID
aspire-wg relay list                                # IDs, members, addresses and announced ports
aspire-wg invite --relay-id <ID> --role consumer    # --relay-id is required once there are several
aspire-wg revoke --relay-id <ID> <name>
aspire-wg relay delete <ID>                         # its members lose access at once
```

A machine that is already enrolled joins another relay by running the `join` command from the new invite. Its key and address stay the same, and the request goes through the tunnel, so **stop `expose` or `connect` first** and start it again afterwards. The role can differ between relays.

A server in several relays shares each AppHost in one of them, with one `expose`:

```bash
aspire-wg expose --share <ID1>=./shop/AppHost --share <ID2>=./billing/AppHost
```

## 6. The agent: letting another service manage relays

`agent` offers another local service a narrow interface on a unix socket, usable by **one local user only** (Linux). Run it as the user that runs `serve`:

```bash
aspire-wg agent --allow-user relay-api --socket /run/aspire-wg/agent.sock
```

The socket's directory must be reachable by that user. The default, under `$XDG_RUNTIME_DIR`, is private to the user running the agent, so pass `--socket` when the service is another user. Since an ordinary user cannot give a file away, the socket is then writable by everyone, and the agent asks the kernel who is calling and drops every other user, root included.

The agent knows nothing about people: the service decides who may do what, and **can give itself access to any relay it created**. It can only see and change relays it created; those made on the command line are out of its reach, and `relay list` marks the agent's with `(agent)`.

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
- A key enrolled with `join` on the command line cannot be added through the agent (403).

## 7. Joining through the relay API

Where the relay is run as a service, people sign in with FolkID instead of receiving invite tokens.

```bash
# The developer, sharing this machine in a relay they made:
aspire-wg login --relay-api https://relay.example          # lists your relays and their IDs
aspire-wg join  --relay-api https://relay.example --relay ID --mode server --name devbox

# Someone invited, with the link the developer sent:
aspire-wg join 'https://relay.example/join#CODE' --relay-api https://relay.example --name laptop
aspire-wg connect

# Later, when the hour has ended:
aspire-wg renew --relay-api https://relay.example
```

- Each command prints a sign-in page. Open it **in a browser on the same machine**: it ends at a port on `127.0.0.1`. On a machine without a browser, forward that port with `ssh -L PORT:127.0.0.1:PORT` (the port is in the address, after `redirect_uri=`).
- Enrolling and renewing need a new FolkID sign-in each time.
- The private key is made on the machine and never sent.
- Removing takes effect at once, open connections included. It, and making relays and join links, is done in the relay service.

### Opening join links from the browser

The join page also has an **Open in aspire-wg** button. It works on a machine where this has been run once, as the user who will join:

```bash
aspire-wg register-links            # undo with: aspire-wg register-links --remove
```

That makes the user's desktop give `aspire-wg://` links to `aspire-wg open`, in a terminal window. It is a registration of the user's own, with no privileges:

| System | What is written | Tools run |
|---|---|---|
| Linux | `~/.local/share/applications/aspire-wg.desktop` (or under `$XDG_DATA_HOME`) | `xdg-mime`, `update-desktop-database` |
| Windows | `HKCU\Software\Classes\aspire-wg` | `reg` |
| macOS | `~/Applications/aspire-wg links.app`, a script that runs the command in Terminal | `osacompile`, `plutil`, `codesign`, `lsregister` |

- The registration holds the full path of the program: run it again if the program is moved.
- A link is `aspire-wg://join?relay-api=URL#CODE`, and `open` accepts nothing else. **Any web page can make one**, so `open` shows the relay API's address and joins only after you answer `y`; it can only join as a consumer, under the machine's host name, and the relay API must be HTTPS (or on this machine). It opens the FolkID sign-in page in your browser (`xdg-open`, `open` or `rundll32 url.dll`; the page is printed as well, and the other commands only print it). It then waits for Enter, so that the window stays readable.
- The code is then an argument of the `aspire-wg open` process, which other programs of the same user can see while it runs. It is single-purpose and of no use without a FolkID sign-in.
- On Linux, a browser installed as a snap or Flatpak opens links through the desktop portal, which only offers applications in the desktop database. `register-links` updates it with `update-desktop-database` (package `desktop-file-utils`) and warns if it cannot; without it such a browser says that no installed app can open the link.
- Linux needs a desktop session (it does nothing useful over SSH), and removing leaves a line in `mimeapps.list` that points at nothing. On macOS the first link makes the system ask whether "aspire-wg links" may control Terminal.

---

# Setting up the server (the developer machine)

## 1. Join

Run the command printed by `invite --role server`, filling in a name:

```bash
aspire-wg join <TOKEN> \
  --relay http://relay.example.com:51821 \
  --relay-key <RELAY_PUBLIC_KEY> \
  --name dev-anna \
  --mode server
```

A key pair is generated locally, the public key is registered, and `private.key` and `wg0.conf` are written (mode `0600`). If `--relay-key` or `--mode` does not match what the relay answered, **nothing is written**. `join` refuses to overwrite a configuration; to start over, run `aspire-wg --reset` and use a fresh invite.

## 2. Start the AppHost

As the project instructions require, Aspire uses **Podman**:

```bash
ASPIRE_CONTAINER_RUNTIME=podman aspire run --detach
aspire describe          # shows resources, state and URLs
```

Stop it with `aspire stop` when you are done. Do not stop it by killing processes or containers.

## 3. Expose the endpoints

```bash
aspire-wg expose
```

`expose` brings up the tunnel, polls `aspire describe --format Json` every 5 seconds, and shares each running resource's `http`/`https` URL on a loopback host:

```
shared through the VPN:
  http://10.213.0.2:17000  aspire-dashboard/http
  https://10.213.0.2:7123  web/https (certificate is issued for localhost)
```

Options: `--apphost PATH`, `--interval 5s`, `--relay-id ID`, `--share ID=APPHOST`, `--relay URL` (the relay inside the VPN; normally not needed).

- Sharing **follows the AppHost**: ports open and close as endpoints appear and disappear. If a poll fails, the current ones stay and a warning is printed once.
- It forwards only to `127.0.0.1`, keeps only resource name, scheme and port from the describe output, and listens on no interface of the machine.
- Run it as the user who runs the AppHost, in the AppHost's directory or with `--apphost`.
- Stop it with Ctrl+C. The ports are withdrawn from the relay.

---

# Setting up the consumer

## 1. Join

```bash
aspire-wg join <TOKEN> \
  --relay http://relay.example.com:51821 \
  --relay-key <RELAY_PUBLIC_KEY> \
  --name tester-bo \
  --mode consumer
```

## 2. Connect

```bash
aspire-wg connect
```

```
open on this machine:
server dev-anna:
  NAME      TYPE     STATE    LINK
  api       Project  Running  http://127.0.0.1:7123  ->  dev-anna:7123
  frontend  Vite     Running  http://127.0.0.1:17000  ->  dev-anna:17000
```

Click a link, or open it in a browser. Resources that have stopped are listed too, without a link. It follows what is shared (checked every 5 seconds, `--interval`).

- The ports are on `127.0.0.1` only.
- The local port has the same number as the server's if it is free and at least 1024; otherwise another one is chosen, and the list says which. At most 256 ports are opened.
- For `https` endpoints the certificate is the developer's `localhost` certificate, which your browser does not trust: accept the warning, or prefer the `http` endpoint where one exists.
- Stop it with Ctrl+C.

---

# Day-to-day operation

| Task | Where | Command |
|---|---|---|
| Start working | dev machine | `ASPIRE_CONTAINER_RUNTIME=podman aspire run --detach`, `aspire-wg expose` |
| Try the application | tester | `aspire-wg connect` |
| Check the tunnel | any | `aspire-wg status` |
| Stop sharing | dev machine | Ctrl+C `expose`, `aspire stop` |
| Add a tester | relay | `aspire-wg invite --role consumer` |
| Remove a tester | relay | `aspire-wg revoke <name>` |
| Let an idle tester back in | relay | `aspire-wg activate <name>` |

`status` shows what the running `serve`, `expose` or `connect` last saw, per peer:

```
peer <public key>
  allowed 10.213.0.2/32, endpoint 198.51.100.7:41234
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
aspire-wg expose [--relay-id ID] [--apphost PATH] [--share ID=APPHOST]... [--interval 5s] [--relay URL]
aspire-wg connect [--interval 5s]
aspire-wg revoke [--relay-id ID] <name>
aspire-wg activate [--relay-id ID] <name>
aspire-wg status
aspire-wg register-links [--remove]
aspire-wg open aspire-wg://join?relay-api=URL#CODE
aspire-wg --reset
```

| Command | Runs on | Purpose |
|---|---|---|
| `init intermediate` | relay | Create keys and state. Refuses to overwrite. |
| `relay` | relay | Make, list and delete relays. |
| `invite` | relay | Create a single-use token and print the matching `join` command. |
| `serve` | relay | Run the relay: VPN, port mappings, enrolment. |
| `agent` | relay | Let one local user manage relays of its own. |
| `revoke` | relay | Remove a member. |
| `activate` | relay | Renew a consumer's session. |
| `join` | server, consumer | Generate keys, redeem a token or link, write the configuration. |
| `login` | server, consumer | Sign in to the relay API and list your relays. |
| `renew` | consumer | Sign in and start this machine's hour of access again. |
| `expose` | server | Share AppHost endpoints. |
| `connect` | consumer | Open what is shared with this machine on `127.0.0.1`. |
| `status` | all | Peers, handshake age, transfer counters. |
| `register-links` | consumer | Have the user's desktop open `aspire-wg://` join links with `open`. |
| `open` | consumer | What such a link runs: shows the relay API, asks, then joins. |
| `--reset` | all | Delete this machine's configuration. |

# Files and environment

The configuration directory is `$ASPIRE_WG_DIR` if set, otherwise your user configuration directory: `~/.config/aspire-wg` on Linux, `~/Library/Application Support/aspire-wg` on macOS, `%AppData%\aspire-wg` on Windows.

| File | On | Content |
|---|---|---|
| `private.key` | all | This machine's WireGuard private key. Never copy it. |
| `wg0.conf` | clients | Address, relay key and endpoint, in `wg-quick` format. **Do not bring it up with `wg-quick`**; `aspire-wg` reads it. |
| `network.json` | relay | Subnet, endpoint, listen port, relay public key. |
| `state.json` | relay | Devices, relays, memberships, sessions and hashed invites (file-locked). |
| `state.json.v1` | relay | Copy of a version 1 `state.json`, written when upgrading. |
| `status` | all | What the running tunnel last saw. No secrets. |
| `tunnel.lock` | all | Held while a tunnel runs: one per configuration directory. |

Files with secrets are written with mode `0600`.

`aspire-wg --reset` deletes these files, and the directory if nothing else is in it. It does not ask for confirmation. Stop `serve`, `expose` or `connect` first; it refuses otherwise. On a server or consumer the relay still lists the machine: `revoke` it there.

# Moving from a version that needed root

Earlier versions used a kernel WireGuard interface, `nft` and `/etc/aspire-wg`.

1. **With the old binary still installed**, stop `serve` and `expose`, then `sudo aspire-wg down` on every machine. This removes the interface and the firewall rules.
2. Copy the configuration to the user who will run it, then remove the old one:

   ```bash
   install -d -m 700 ~/.config/aspire-wg
   sudo cp /etc/aspire-wg/{private.key,wg0.conf} ~/.config/aspire-wg/        # server or consumer
   sudo cp /etc/aspire-wg/{private.key,network.json,state.json} ~/.config/aspire-wg/   # relay
   sudo chown "$USER" ~/.config/aspire-wg/*
   ```

   A server or consumer that used `ASPIRE_WG_DIR` can keep using it.
3. Install the new binary everywhere. Keys, addresses and memberships carry over; old and new versions do not work together.
4. On the relay, start `serve`, and run `activate` for each consumer: sessions were held by the kernel and are not carried over.

On Ubuntu, delete the copy an old version left in `/etc/wireguard/wg0.conf`.

# Security considerations

- WireGuard authenticates and encrypts everything between each client and the relay. **The relay sees the traffic** and decides who reaches what, so treat it as trusted.
- Aspire dashboards and services are often unauthenticated in development. **The relay's grants are then the only access control.** One invite and key per person and machine; revoke when finished. Session expiry limits how long an unused machine keeps access; it does not protect against a stolen key in use.
- On a consumer, the ports `connect` opens can be used by **every user and program on that machine**, as any loopback service can.
- Running without root limits the damage a fault in `aspire-wg` can do to what its user can do. Give the relay a user of its own.
- The relay limits open connections per consumer (128) and in total (1024).
- `expose` never listens on the machine's interfaces and never reads secrets from the describe output.
- Only the relay's UDP WireGuard port and TCP enrolment port face the Internet. The public port offers enrolment (`POST /v1/join`) and nothing else.

# Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `not a relay (run aspire-wg init intermediate first)` | A relay command where there is no `network.json`, or with another `ASPIRE_WG_DIR` than at `init`. |
| `already in use (serve, expose or connect is running)` | One tunnel per configuration directory. Stop the running one. |
| `join: ... does not match --relay-key` | The responder is not the relay you expect. Check the endpoint and the key; do not proceed. |
| `join` fails with an invalid or expired token | Tokens are single-use and expire (default 15 min). Issue a new one. |
| `join: cannot reach the relay through the tunnel` | Is `serve` running on the relay? |
| `up` or `down`: there is no network interface | They are gone: `serve`, `expose` and `connect` each run the tunnel. |
| `expose` warns with `(409)` | This machine is a server in several relays: pass `--relay-id`, or `--share` for each. |
| `status` shows `no handshake` | UDP 51820 is blocked, the endpoint is wrong, or `serve` is not running. |
| `connect` says your access has run out | `aspire-wg renew --relay-api URL`, or `activate` on the relay. |
| `connect` says nothing is shared | Is `expose` running, on a server in the same relay? Is the AppHost up? |
| `warning: could not read AppHost state` | `aspire describe` failed (AppHost not running, or wrong directory). Pass `--apphost`. |
| `port N NOT exposed` | Two things use that port number in the tunnel, for example the relay API's own port. |

# Limitations

- **TCP only**, HTTP(S) endpoints of the AppHost only. There is no general network between the machines: no ping, no SSH, no access to services that are not announced.
- **Names**: consumers use `127.0.0.1` addresses. There is no reverse proxy with hostnames or TLS.
- **Throughput**: the userspace network stack is slower than kernel WireGuard. This has not been measured here.
- **Platforms**: tested on Linux. macOS and Windows binaries build but are untested. The agent is Linux only.
- **IPv4 only** inside the VPN.

Everything in this guide is covered by behaviour in `src/aspire-wg/`; run `go test ./...` there to verify your build.
