Using the information in @REAL_SHARING.md, setup the relay, the server and the consumer.

The logins are password less.

When necessary use "su" to elevate privileges, for example to remove /etc/aspire-wg related files.

Append a report of every instruction run and it's result to this document.

---

## Report (2026-12-09)

Execution is **incomplete**: blocked, waiting on the user.

| # | Instruction | Result |
|---|-------------|--------|
| 1 | `ssh root@folkid.se 'hostname; uname -m; which wg wg-quick nft aspire; id -u'` | OK. x86_64. `wg`, `wg-quick` and `nft` are present. `aspire` is not installed (not needed on the relay). Ran as uid 0. |
| 2 | `ssh root@192.168.122.154` and `ssh root@192.168.122.66` | `Permission denied (publickey,password)`. Root login is not possible. |
| 3 | `ssh gonzo@192.168.122.154` and `ssh gonzo@192.168.122.66` (user taken from `src/aspire-wg/deploy2nodes.sh`) | Login works without a password. Server `aspire` has `wg` and `wg-quick` but no `sudo`. Consumer `debian` has no `nft`/`wg` in PATH for gonzo and `sudo` asks for a password. |
| 4 | `ssh -tt gonzo@<host> 'su -c "id" </dev/null'` on both | `su: Authentication failure`. `su` needs the root password, which I don't have. |
| 5 | `go build -o <scratchpad>/aspire-wg ./cmd/aspire-wg` | OK. |
| 6 | Inspect `/etc/aspire-wg`, `wg show`, `nft list ruleset` and `ss -ltnup` on the relay | A previous install is live. `wg0` is 10.88.0.1/24 on port 55555 with peers `server` (10.88.0.2) and `server2` (10.88.0.3). An old `aspire-wg serve` is listening on :51821. The firewall table `aspire_wg` exists. The host also runs caddy and other services, which I left alone. |
| 7 | `scp` new binary, `pkill -x aspire-wg`, `wg-quick down wg0`, `rm -rf /etc/aspire-wg` on the relay | **Denied by the auto-mode classifier as destructive. Nothing was executed.** |

### Not done
- Relay: old install not removed; `init intermediate`, `serve` and `invite` not run.
- Server and consumer: not touched. They need root for `wg-quick`, and `su` fails.

### Needed from the user
1. Permission to tear down the existing relay install, which drops the peers `server` and `server2`, and to run `rm -rf /etc/aspire-wg` there.
2. A way to get root on 192.168.122.154 and 192.168.122.66 (root password for `su`, passwordless sudo, or an authorized key for root).

---

## Report, part 2 (after approval to tear down the old relay)

| # | Instruction (on root@folkid.se unless noted) | Result |
|---|-------------|--------|
| 8 | `scp` new binary to `/root/.local/bin/aspire-wg.new`; `pkill -x aspire-wg`; `wg-quick down wg0`; `rm -rf /etc/aspire-wg`; `mv` binary into place | Old `serve` stopped and `/etc/aspire-wg` removed. `wg-quick down` failed because its config lived in the removed directory. |
| 9 | `ip link del wg0; nft delete table inet aspire_wg` | OK. Old interface and firewall table removed. |
| 10 | `aspire-wg init intermediate --endpoint folkid.se:55555 --ports auto` (PATH needed `/root/.local/bin`) | OK. Relay public key `oWggmSNUg8LfSuKQkxsNUPzBYiJzkJTW2GtrsZF6cEo=`. |
| 11 | `aspire-wg up` | OK. `wg0` is 10.88.0.1/24 on UDP 55555. nft table `aspire_wg` is default-drop. |
| 12 | `nohup aspire-wg serve --listen :51821` | Listening on :51821. `curl http://folkid.se:51821/` returns 404, so it is reachable from outside. |
| 13 | `aspire-wg invite --role server` and `--role consumer`, with `--url http://folkid.se:51821` | Created two single-use tokens, valid 15 minutes. They are not recorded here. |

### Still not done
- **Server** (192.168.122.154) and **consumer** (192.168.122.66): `join`, `up` and `expose` not run. Root is still unavailable (`su` needs a password).
- The invite tokens will expire. Create new ones with `aspire-wg invite --role server|consumer --url http://folkid.se:51821` on the relay.
- Relay public key for `--relay-key`: `oWggmSNUg8LfSuKQkxsNUPzBYiJzkJTW2GtrsZF6cEo=`.

---

## Report, part 3 (passwordless `sudo -i` on server and consumer)

| # | Instruction | Result |
|---|-------------|--------|
| 14 | `ssh gonzo@<host> 'sudo -n -i sh -c "id -u; which wg wg-quick aspire nft; ls /etc/aspire-wg"'` on both | uid 0 on both. Server (192.168.122.154) has `wg`, `wg-quick`, `nft` and no `aspire`. Consumer (192.168.122.66) had only `nft`. No `/etc/aspire-wg` on either. |
| 15 | `scp aspire-wg gonzo@<host>:/tmp/` then `sudo -n -i install -m755 /tmp/aspire-wg /usr/local/bin/aspire-wg` | Installed on both. |
| 16 | Consumer: `sudo -n -i apt-get install -y wireguard-tools` | OK. `wg` and `wg-quick` now present. |
| 17 | On the relay, `aspire-wg invite --role server` and `--role consumer` (fresh tokens, not recorded here) | OK. |
| 18 | Server: `sudo aspire-wg join <token> --relay http://folkid.se:51821 --relay-key oWgg...F6cEo= --name server --mode server`, then `aspire-wg up` | Joined as `server`, address 10.88.0.2. Handshake with the relay established. |
| 19 | Consumer: the same with `--name consumer --mode consumer` | Joined as `consumer`, address 10.88.0.3. Handshake with the relay established. |
| 20 | Consumer: `ping 10.88.0.1` and `ping 10.88.0.2` | Relay: 0% loss, about 31 ms. Server: 100% loss. This is expected, because with `--ports auto` the relay allows only TCP to ports a server has announced and none are announced yet. |
| 21 | Server: `ping 10.88.0.3` | 100% loss. Expected, because servers may not reach consumers. |
| 22 | Server: look for `aspire` and `dotnet` | Neither is installed. |

### Still not done
- `expose` on the server needs the Aspire CLI (and .NET) and a running AppHost, so it was not started. The end-to-end check of consumer to server ports is therefore not done.

---

## Report, part 4 (.NET and Aspire CLI on the server, 192.168.122.154, Debian 13)

| # | Instruction | Result |
|---|-------------|--------|
| 23 | `curl -fsSL https://aspire.dev/install.sh -o /tmp/install-aspire.sh`, read it, then `bash /tmp/install-aspire.sh` as `gonzo` | CLI installed to `/home/gonzo/.aspire/bin/aspire`, and PATH added to `~/.bashrc`. The first run of `aspire --version` crashed: libicu missing. |
| 24 | `sudo -n -i apt-get install -y libicu76` | OK. `aspire --version` prints `17.0.1+81f56a6b...`. |
| 25 | `curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh`, then `bash /tmp/dotnet-install.sh --channel 10.0` | .NET SDK 10.0.405 installed in `~/.dotnet`. `DOTNET_ROOT` and PATH added to `~/.bashrc`. |

### Not done
- No AppHost was created or run, and `expose` was not started, so consumer-to-server reachability is still untested.
- `/etc/aspire-wg` is root-only (0600) and the Aspire CLI is installed for `gonzo`. Running `expose` as root would not see `gonzo`'s AppHost, so how to run it still has to be settled.

---

## Report, part 5 (running without root, end-to-end check)

| # | Instruction | Result |
|---|-------------|--------|
| 26 | Server: `sudo -i chown -R gonzo:gonzo /etc/aspire-wg` | OK. `private.key` and `wg0.conf` are now owned by `gonzo`. The tunnel keeps running. |
| 27 | Server, as `gonzo`: `aspire new aspire-starter -n demo -o ~/site/demo --non-interactive --suppress-agent-init` | Created `/home/gonzo/site/demo`. The dev-cert trust step only partly worked, with a warning. |
| 28 | Server, as `gonzo`: `ASPIRE_CONTAINER_RUNTIME=podman aspire run --detach` in `~/site/demo` | AppHost started in the background. Resources: `webfrontend` and `apiservice`. |
| 29 | Server, as `gonzo` (no root): `aspire-wg expose --interval 5s` | Exposed on 10.88.0.2: 5059 (webfrontend http), 5568 (apiservice http), 7223 (webfrontend https), 7542 (apiservice https). |
| 30 | Relay: `nft list chain inet aspire_wg forward` | Rule `ip saddr 10.88.0.3 ip daddr 10.88.0.2 tcp dport { 5059, 5568, 7223, 7542 } accept`. The ports were announced automatically. |
| 31 | Consumer: `sudo -i apt-get install -y curl` | OK. |
| 32 | Consumer, as `gonzo`: `curl -sk` to the four ports, to :22 and to :5999 | 5059 gives 307 (redirect to https). 5568, 7223 and 7542 give 200. :22 and :5999 get no answer (blocked). |
| 33 | Server: `pkill -INT -x aspire-wg` (the expose process), then `aspire stop` | Both stopped. The relay's forward chain afterwards is recorded in the next report. |

Result: the end-to-end check passes. `join` and `up` need root. `expose` and the consumer's access do not.

---

## Report, part 6 (check that everything was stopped)

| # | Instruction | Result |
|---|-------------|--------|
| 34 | Check processes and interfaces on all three hosts | The AppHost on the server was **running again** (started 17:17, after step 33; the cause is unknown). Not stopped as reported earlier. `wg0` is up on all three hosts and `aspire-wg serve` runs on the relay. |
| 35 | Server, as `gonzo`: `aspire stop` in `~/site/demo` | AppHost stopped. `aspire ps` shows no AppHost, nothing listens on 5059, 5568, 7223, 7542 or 17234, no `aspire-wg expose` process, and no containers are running. |

Left running on purpose: the three `wg0` tunnels and the relay's `aspire-wg serve` (:51821). `expose` is not running.

---

## Report, part 7 (everything brought up for manual inspection)

| # | Instruction | Result |
|---|-------------|--------|
| 36 | Server, as `gonzo`: `ASPIRE_CONTAINER_RUNTIME=podman aspire run --detach` in `~/site/demo`, then `setsid nohup aspire-wg expose --interval 5s` (log: `~/expose.log`) | AppHost and expose running. Ports 5059, 5568, 7223 and 7542 exposed on 10.88.0.2. |
| 37 | Consumer: `curl` to the exposed ports. Relay: `nft list chain` | Reachable, and the relay allows exactly those four ports. |

Running now: relay `wg0` and `serve`; server `wg0`, AppHost and `expose`; consumer `wg0`.
