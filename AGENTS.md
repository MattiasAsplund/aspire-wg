# Agent Settings

# What is this?

`aspire-wg` is a single Go command-line tool (module `aspirewg`, source in `src/aspire-wg/`) that lets other machines reach the web endpoints of a locally running [.NET Aspire](https://aspire.dev) AppHost over a private WireGuard VPN, without root on any of them. Aspire binds its endpoints to loopback (`127.0.0.1`/`::1`) only, so a development environment on one machine cannot normally be opened from another. `aspire-wg` solves that without exposing anything to the public network.

## Architecture

**Nothing needs root.** WireGuard runs inside the process (`golang.zx2c4.com/wireguard` with a userspace TCP/IP stack): no interface, route, firewall rule or external tool. The VPN carries port mappings only. Do not add anything that needs privileges, a TUN device or packet forwarding.

Three kinds of machine take part (default subnet `10.213.0.0/24`, addresses that exist only inside the processes):

- **Relay ("intermediate")**: a publicly reachable host running `serve`, the hub. It holds the peer list, hands out addresses (it takes the first host address), and is the only path between peers: a consumer asks it with `CONNECT <server address>:<port>`, and it connects only if that is exactly a grant of a consumer with a live session.
- **Server**: the machine running the Aspire AppHost. `expose` accepts connections from the relay's address only and forwards them to the AppHost's loopback ports.
- **Consumer**: `connect` opens a port on `127.0.0.1` for each grant (`GET /v1/mappings`).

A tunnel exists only while `serve`, `expose` or `connect` runs, one per configuration directory (`tunnel.lock`).

### Enrolment

The relay admin creates a single-use, time-limited invite token for a role (`invite --role server|consumer`; tokens are stored only as SHA-256 hashes). A new machine runs `join <token> --relay URL --name NAME`, generates its own key pair locally (the private key never leaves the machine), and sends only its public key to the relay's plain-HTTP enrolment endpoint (port 51821, `POST /v1/join`, the only thing the public port offers). `--relay-key` pins the relay's public key and `--mode` pins the expected role, so a client refuses a mismatching relay or invite. `revoke <name>` removes a member.

`/v1/join` is for new devices; its response names the joined relay (`relay_id`). An enrolled device joins a further relay with `POST /v1/memberships` (`token`, `name`), accepted only inside the tunnel: the relay identifies the device by its source address, which WireGuard ties to its key, so knowing a public key is not enough to add a machine to a relay. On an enrolled machine `join` does this through a tunnel of its own, so `expose`/`connect` must be stopped; an optional `role` makes the relay refuse an invite for another role.

### Deep links

`register-links` has the user's desktop hand `aspire-wg://` links to `aspire-wg open`, in a terminal window (Linux: a desktop entry, the default set with `xdg-mime` and the database updated with `update-desktop-database`, which the desktop portal of snap and Flatpak browsers needs; Windows: `HKCU\Software\Classes`; macOS: a script application in `~/Applications`). It is per user and needs no privileges; `--remove` undoes it. The relay service's join page makes the link, `aspire-wg://join?relay-api=URL#CODE`. Any web page can make one too, so `open` is deliberately narrow: exactly that form, one argument and no flags, a relay API that `relayapi` accepts and that is plain printable ASCII, and only a consumer join, after the address has been shown and the person has answered `y`. It hands the sign-in page to the system's browser launcher (`xdg-open`, `open`, `rundll32 url.dll`; http(s) pages only, and the page is printed too), which the other commands do not. It then waits for Enter, as its window closes with it. The code becomes a process argument; this is accepted on the same grounds as the code in a link's fragment.

### Announced ports

Aspire picks its endpoint ports at random on every run, so there is no static port list. The relay opens nothing by default; `expose` announces the ports it actually forwards (`POST /v1/ports` in the tunnel, only when the set changes, retried on failure, cleared on exit). `relay_id` names the relay the ports are for; it may be left out only if the device is a server in exactly one (409 otherwise), and a relay the device does not serve is refused like an unknown one (403). `expose --relay-id` sends it, and `--share ID=APPHOST` shares one AppHost in each of several relays.

### Applying state

`wgconf.Access` turns memberships into allowed (consumer, server, port) combinations. The gateway reads the state for every request, and every second `serve` sets the tunnel's peers from it, cuts open connections that are no longer allowed (all of them if the state cannot be read) and writes `status`. A removed device stays a peer for one more round, so that it can be told its connections are closed. Consumers also need a live session (1 h, stored in `state.json`, renewed by use, never revived by it); only a consumer join, `activate`, the agent and the relay API start one.

### Exposing the AppHost

`expose` polls `aspire describe --format Json` (default every 5 s) and forwards each running resource's `http`/`https` URL on a loopback host, on the same port number inside the tunnel. Forwards follow the AppHost, and a failed poll keeps the current ones. Safeguards: it listens on no interface of the machine, serves only the relay, always targets `127.0.0.1`, and keeps only resource name, type and state, and each endpoint's scheme and port, from the describe output, never URLs, tokens or environment variables. It announces these with the ports; the relay lists them to consumers, and `connect` shows them as a table with links. They are for display only (access follows the ports), and control characters are stripped, as they are printed on another machine. `connect` listens on `127.0.0.1` only.

## Commands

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
```

State and keys live in `$ASPIRE_WG_DIR`, by default the user's configuration directory (`~/.config/aspire-wg`): `private.key`, `wg0.conf` (clients; read by `aspire-wg`, not for `wg-quick`), and on the relay `network.json` and `state.json`. Files with secrets are written with mode `0600`. `state.json` (version 2) holds devices, relays, memberships, sessions and invites; a version 1 file is migrated into a relay called `default` when first read, and kept as `state.json.v1`. `invite` and `revoke` need `--relay-id` once there are several relays, and never pick one. `expose` needs the `aspire` CLI; nothing else is run, except by `register-links`, which uses the system's own registration tools (`xdg-mime` and `update-desktop-database`, `reg`, or `osacompile`/`plutil`/`codesign`/`lsregister`), and by `open`, which launches the browser.

## Code layout (`src/aspire-wg/`)

- `cmd/aspire-wg`: `main`, wires the real tunnel, clock, randomness and signals into `cli.Env`.
- `internal/cli`: command implementations. All side effects go through `Env` (directory, command runner, tunnel, forwarder, output, clock, randomness, sleep) so they are testable with fakes.
- `internal/tunnel`: the userspace WireGuard device and its TCP stack (dial, listen, peers, status).
- `internal/gateway`: the relay's `CONNECT` and mapping list, and the consumer's local listeners.
- `internal/wgconf`: the client configuration file, address allocation and who may reach what (pure).
- `internal/wgkey`, `internal/filelock`: WireGuard keys; the non-blocking tunnel lock.
- `internal/relay`: persistent store of devices, relays, memberships, sessions and invites (file-locked JSON).
- `internal/enroll`: the join protocol, HTTP handler and client.
- `internal/relayapi`: client of the FolkID Relay API (which lives in `asplund-software`): FolkID sign-in (PKCE, loopback redirect), enrolment and renewal. It talks HTTPS only, or HTTP to this machine. A join link carries its code after `#`; this is an accepted exception to keeping secrets out of URLs, as the fragment is not sent to a server.
- `internal/agent`: the HTTP API on a unix socket through which another local service manages relays; peer-credential check (Linux). It uses only the store's managed operations (`relay/managed.go`), so it cannot touch relays made on the command line, and it refuses public keys enrolled there (only devices it enrolled itself, marked `managed` in the state).
- `internal/discover`: parses `aspire describe` JSON into exposable endpoints (fixture in `testdata/`).
- `internal/forward`: the TCP forwarder to loopback.

Run all tests with `go test ./...` from `src/aspire-wg/`. Each package has `_test.go` files. `internal/e2e` holds the end-to-end tests:

- `TestUserspaceSharingWithoutPrivileges` runs relay, server, consumer and a hostile client (`e2e/probe`) as real processes over loopback. It needs no privileges and is part of `go test ./...`.
- The LXC lab tests are opt-in: `sudo ASPIRE_WG_LXC=1 $(command -v go) test -count=1 -v ./internal/e2e`. The test needs root for containers and bridges; `aspire-wg` in them runs as an ordinary user, and the tests check that. `TestTwoRelaysStayIsolatedOnOneInterface` sends real traffic between two relays, and is the one to run after changing who may reach what. `TestAspireTemplatePortsReachConsumerThroughRelay` installs the Aspire CLI from aspire.dev on the server, generates a template site, runs it and checks the ports reach the consumer (see its header); `TestRelayAPITakesAConsumerFromLinkToOpenPort` runs the real relay API, built from `asplund-software`, with only Keycloak stood in for (`internal/e2e/front`, see its header).

Security properties (only granted ports reachable, a deep link that does nothing without consent, loopback-only listeners, no privileges, no leaking of describe secrets, single-use tokens, refusing to overwrite keys) are behaviour that must stay covered by tests.

---

# Development process

## Test-driven development (required)

This is the most important section of this file. TDD keeps new features and bug fixes testable and controlled. Where another consideration seems to argue for skipping it, raise that with the maintainer; do not decide it yourself.

It applies to all new and changed behaviour, in every language in this repository.

### The cycle: red, green, refactor, repeat

1. **Red:** write one small test for the next piece of behaviour. Run it and **see it fail for the expected reason**. A compile error, a typo or a missing fixture is not that reason; add the empty function or type first, if needed, so the test fails on its assertion. A test that passes at once proves nothing about the change.
2. **Green:** write the least code that makes it pass. Run the test again.
3. **Refactor:** clean up code and tests while they stay green. Refactoring adds no behaviour.
4. **Repeat** in small steps. Do not write the implementation first and the tests afterwards, and do not write a large batch of tests before any code.

### New features

- Start from the behaviour: write down what must happen, including what must be refused, and turn each point into a test.
- Start at the boundary where the behaviour is observed (an endpoint, a command, a component), then drive the internals with smaller tests.

### Bug fixes

- Start with a test that reproduces the bug, and see it fail on the unfixed code.
- Then fix the bug. The test stays, as protection against regression.
- If the bug cannot be reproduced in a test, say so and explain why before changing code. Do not present such a fix as verified.

### Changing code that has no tests

- Before changing it, write characterization tests that pin down the current behaviour of what you are about to touch. They pass from the start; that is expected.
- Then follow the cycle for the change itself.
- A refactoring must not change behaviour. Tests for that behaviour must exist and be green both before and after.

### What to test

- **Failure, not only success:** test what must be rejected as well as what must work: malformed input, missing configuration, unauthorized access.
- **Time and randomness:** inject the clock and the source of randomness where a test depends on them. Do not use sleeps to wait for something to happen.
- **Test data:** never use real personal data, credentials or production keys in tests or fixtures. Use synthetic data.
- **Real dependencies:** tests that touch a database, cache or other service the project runs in a container use the real thing, not a mock. External systems that cannot be run locally are replaced at the boundary by a fake with a narrow interface.
- Tests that create or remove data must not run against data that is to be kept.

### Definition of done

- A change is **not accepted** unless the test suites of every module it touches, or whose contract it changes, are green.
- Report what was run and the result. If something could not be run, say so; never report it as passing.
- A pull request says which tests cover the change and, for a bug fix, which test reproduced the bug.
- Do not disable, skip or delete tests, or weaken their assertions, to get to green. If a test is wrong because the intended behaviour changed, change it and say why in the pull request.
- A failure that was there before your change is reported, not hidden.
- A flaky test is a bug.
- A type check or linter (where the project has one) is required too, but is not a test.

## Branches and pull requests

- Larger changes are developed on a separate branch and resolved through a pull request. Do not commit them directly to the main branch.
- A pull request must have green tests before it can be merged.
- Keep pull requests focused. Small, low-risk fixes may go directly to main at the maintainer's discretion; when in doubt, use a branch and pull request.

---

# Infrastructure

## Aspire with Podman

- The AppHost defines the resources and wires their configuration.
- The container runtime is **Podman**, not Docker. Tell Aspire with `ASPIRE_CONTAINER_RUNTIME=podman`.
- Services get their configuration (connection strings, ports, credentials) from the environment, which the AppHost sets. Do not hard-code it in application code. Fixed credentials in the AppHost are for development only.

## Starting and stopping the AppHost

- Start with `ASPIRE_CONTAINER_RUNTIME=podman aspire run` (add `--detach` to get the shell back); stop with `aspire stop`.
- Never start or stop the AppHost by killing processes or containers (`kill`, `pkill`, `podman stop/rm`). That can hit the AppHosts of other projects on the same machine.
- `aspire describe` shows the state and URLs of the resources; `aspire logs <resource>` shows their logs.
- Leave the AppHost stopped when you are done with a task, unless asked otherwise.
