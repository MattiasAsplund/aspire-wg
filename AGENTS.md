# Agent Settings

# What is this?

`aspire-wg` is a single Go command-line tool (module `aspirewg`, source in `src/aspire-wg/`) that lets other machines reach the web endpoints of a locally running [.NET Aspire](https://aspire.dev) AppHost over a private WireGuard VPN. Aspire binds its endpoints to loopback (`127.0.0.1`/`::1`) only, so a development environment on one machine cannot normally be opened from another. `aspire-wg` solves that without exposing anything to the public network.

## Architecture

Three kinds of machine take part in one VPN (default subnet `10.213.0.0/24`, interface `wg0`):

- **Relay ("intermediate")**: a publicly reachable host that runs WireGuard as the hub. It holds the peer list, hands out addresses (the relay itself takes the first host address), and enforces an `nft` firewall: between peers, **consumers may reach only the ports that servers in the same relay announced, and only while they have a session**; on the relay host, peers reach only the enrolment port and ping. Traffic not using `wg0` is not filtered.
- **Server**: the machine running the Aspire AppHost. It joins the VPN and runs `expose`, which publishes the AppHost's loopback HTTP(S) endpoints on its VPN address.
- **Consumer**: a machine (for example a tester's or a colleague's) that joins the VPN to open those endpoints.

### Enrolment

The relay admin creates a single-use, time-limited invite token for a role (`invite --role server|consumer`; tokens are stored only as SHA-256 hashes). A new machine runs `join <token> --relay URL --name NAME`, generates its own key pair locally (the private key never leaves the machine), and sends only its public key to the relay's plain-HTTP enrolment endpoint (`serve`, port 51821, `POST /v1/join`). The relay registers the peer, reloads WireGuard without dropping tunnels, and returns the address, subnet and endpoint. `--relay-key` pins the relay's public key and `--mode` pins the expected role, so a client refuses a mismatching relay or invite. On its first join a machine also refuses a VPN subnet that overlaps one of its own networks (`cli/local_networks.go`). `revoke <name>` removes a peer.

`/v1/join` is for new devices; its response names the joined relay (`relay_id`). An enrolled device joins a further relay with `POST /v1/memberships` (`token`, `name`), accepted only over the VPN: the relay identifies the device by its source address, so knowing a public key is not enough to add a machine to a relay. On an enrolled machine `join` does this through the tunnel; an optional `role` makes the relay refuse an invite for another role.

### Announced ports

Aspire picks its endpoint ports at random on every run, so there is no static port list. The relay opens nothing by default; `expose` announces the ports it actually forwards (`POST /v1/ports` to the relay's VPN address, only when the set changes, retried on failure, cleared on exit). `relay_id` names the relay the ports are for; it may be left out only if the device is a server in exactly one (409 otherwise), and a relay the device does not serve is refused like an unknown one (403). `expose --relay-id` sends it. The relay identifies the server by its WireGuard source address, accepts the call only on its own VPN address, stores the ports per server and relay and re-applies the firewall.

### Applying state

`wgconf.Access` turns memberships into allowed (consumer, server, port) combinations, which live in the nft set `access`; replies are checked against it too, so removing one stops open connections. Consumers also need a live entry in the set `session` (1 h, renewed by their packets; replies need it too). Reloads never flush or fill that set; only a consumer join and `aspire-wg activate` (relay host only) add to it, via `wgconf.SessionScript`. `cli.Reload` holds the state lock while it writes `wg0.conf` (the firewall as inline `PreUp` commands), applies the firewall and then syncs WireGuard. On any failure it withdraws all grants. `serve` reconciles at start and every 30 s.

### Exposing the AppHost

`expose` polls `aspire describe --format Json` (default every 5 s) and forwards each running resource's `http`/`https` URL on a loopback host to the same port on the VPN address. Forwards follow the AppHost: they are opened and closed as endpoints appear and disappear, and a failed poll keeps the current forwards. Safeguards: it never listens on a wildcard address, always targets `127.0.0.1`, and keeps only resource name, scheme and port from the describe output, never URLs, tokens or environment variables.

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
aspire-wg expose [--relay-id ID] [--apphost PATH] [--interval 5s] [--bind ADDR] [--relay URL]
aspire-wg revoke [--relay-id ID] <name>
aspire-wg activate [--relay-id ID] <name>
aspire-wg up | down | status
```

State and keys live in `/etc/aspire-wg` (override with `ASPIRE_WG_DIR`): `private.key`, `wg0.conf`, and on the relay `network.json` and `state.json`. Files are written with mode `0600`. `state.json` (version 2) holds devices, relays, memberships and invites; a version 1 file is migrated into a relay called `default` when first read, and kept as `state.json.v1`. `invite` and `revoke` need `--relay-id` once there are several relays, and never pick one. `up`, `down` and `status` wrap `wg-quick` and `wg show`. On Ubuntu, whose AppArmor profile confines `wg-quick`, it is given a root-owned copy of the config in `/etc/wireguard`, written through `sudo` when not root (`cli/wireguard.go`). The tool needs `wg`, `wg-quick` and, on the relay, `nft`; `expose` needs the `aspire` CLI.

## Code layout (`src/aspire-wg/`)

- `cmd/aspire-wg`: `main`, wires real commands, clock, randomness and signals into `cli.Env`.
- `internal/cli`: command implementations. All side effects go through `Env` (directory, command runner, output, clock, randomness, forwarder, sleep) so they are testable without root or real WireGuard.
- `internal/wgconf`: pure generation of WireGuard configs, address allocation and the `nft` rules.
- `internal/relay`: persistent store of devices, relays, memberships and invites (file-locked JSON).
- `internal/enroll`: the join protocol, HTTP handler and client.
- `internal/relayapi`: client of the FolkID Relay API (which lives in `asplund-software`): FolkID sign-in (PKCE, loopback redirect), enrolment and renewal. It talks HTTPS only, or HTTP to this machine. A join link carries its code after `#`; this is an accepted exception to keeping secrets out of URLs, as the fragment is not sent to a server.
- `internal/agent`: the HTTP API on a unix socket through which another local service manages relays; peer-credential check (Linux). It uses only the store's managed operations (`relay/managed.go`), so it cannot touch relays made on the command line, and it refuses public keys enrolled there (only devices it enrolled itself, marked `managed` in the state).
- `internal/discover`: parses `aspire describe` JSON into exposable endpoints (fixture in `testdata/`).
- `internal/forward`: the loopback-to-VPN-address TCP forwarder.

Each package has `_test.go` files (`internal/e2e` holds the opt-in LXC lab tests; `TestTwoRelaysStayIsolatedOnOneInterface` sends real traffic between two relays, and is the one to run after changing the firewall; `TestAspireTemplatePortsReachConsumerThroughRelay` installs the Aspire CLI from aspire.dev on the server, generates a template site, runs it and checks the ports reach the consumer, see its header for how to run it); `TestRelayAPITakesAConsumerFromLinkToOpenPort` runs the real relay API, built from `asplund-software`, with only Keycloak stood in for (`internal/e2e/front`), see its header; run all tests with `go test ./...` from `src/aspire-wg/`. Security properties (default-deny firewall, no wildcard binds, no leaking of describe secrets, single-use tokens, refusing to overwrite keys) are behaviour that must stay covered by tests.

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
