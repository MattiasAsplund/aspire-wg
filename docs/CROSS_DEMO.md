# Demo: a web site on Linux, opened on a Mac, through folkid.se

You need three computers:

| Name | Computer | What it does |
|---|---|---|
| Relay | `folkid.se` (Linux) | Passes traffic between the other two |
| Server | This Linux computer | Runs the web site with Aspire |
| Consumer | A Mac | Opens the web site |

`aspire-wg` does not need root. Before you start:

- You can log in to `folkid.se` with SSH.
- The firewall of `folkid.se` lets in **UDP 51820** and **TCP 51821**. Changing a firewall usually needs an administrator.
- The server has Go, Podman, the Aspire CLI and Node.js 24 from [nodejs.org](https://nodejs.org). The Node.js package of Ubuntu or Debian cannot run TypeScript, so the API of the site would stop. `node -p process.features.typescript` must not print `false`.

The relay can read the traffic of this demo, because the web site uses plain `http`.

Replace `USER` with your user name on `folkid.se`.

## 1. Build the program (server)

This builds it for every platform. Run it in the repository folder:

```bash
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    ext=""; [ $os = windows ] && ext=.exe
    (cd src/aspire-wg && CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
      go build -trimpath -o ../../dist/aspire-wg-$os-$arch$ext ./cmd/aspire-wg)
  done
done
```

## 2. Copy the program to the other computers

First find the processor type of the relay and the Mac. Run `uname -m` on each:

- `x86_64`: use the file ending in `amd64`
- `aarch64` or `arm64`: use the file ending in `arm64`

The commands below assume `amd64` for the relay and `arm64` for the Mac. Change the file names if yours differ.

On the server:

```bash
scp dist/aspire-wg-linux-amd64 USER@folkid.se:aspire-wg
scp dist/aspire-wg-darwin-arm64 USER@folkid.se:aspire-wg-mac
cp dist/aspire-wg-linux-$(go env GOARCH) ~/aspire-wg
```

On the Mac:

```bash
scp USER@folkid.se:aspire-wg-mac ~/aspire-wg
chmod +x ~/aspire-wg
```

## 3. Start the relay (folkid.se)

```bash
ssh USER@folkid.se
./aspire-wg init intermediate --endpoint folkid.se:51820
nohup ./aspire-wg serve > serve.log 2>&1 &
echo $! > serve.pid
cat serve.log
```

Run `init` only the first time. The relay stops if `folkid.se` restarts. To start it again, run the `nohup` line.

## 4. Connect the server and the Mac to the relay

Each computer needs its own invitation. An invitation works once, for 15 minutes.

**On the relay**, make an invitation for the server:

```bash
./aspire-wg invite --role server
```

It prints a command that starts with `aspire-wg join`. Copy it to the **server**. Write `~/` in front, replace `<name>` with `linux`, and run it.

**On the relay**, make an invitation for the Mac:

```bash
./aspire-wg invite --role consumer
```

Copy that command to the **Mac**. Write `~/` in front, replace `<name>` with `mac`, and run it.

If a computer says it is already set up, run `~/aspire-wg --reset` on it and use a new invitation. This deletes its old keys.

## 5. Create and share the web site (server)

```bash
export PATH="$HOME/.aspire/bin:$PATH" ASPIRE_CONTAINER_RUNTIME=podman
aspire new aspire-ts-starter -n demo -o ~/demo --non-interactive --suppress-agent-init
cd ~/demo
aspire run --detach --non-interactive
~/aspire-wg expose
```

Leave it running. It lists the ports it shares.

## 6. Open the web site (Mac)

```bash
~/aspire-wg connect
```

After a few seconds it shows a table like this:

```
open on this machine:
server linux:
  NAME      TYPE        STATE    LINK
  app       Executable  Running  http://127.0.0.1:32353  ->  linux:32353
  frontend  Executable  Running  http://127.0.0.1:32354  ->  linux:32354
```

Hold Cmd and double-click a link to open it (in iTerm, one click is enough). `frontend` is the web site. `app` is its API, which shows "not found" on its front page.

Leave `connect` running while you use the site. The access lasts one hour after the last use. To get it again, run this on the relay and restart `connect`:

```bash
./aspire-wg activate mac
```

## 7. Stop

**Mac:** press Ctrl+C.

**Server:** press Ctrl+C, then:

```bash
aspire stop
```

**Relay:** remove both computers and stop the relay:

```bash
./aspire-wg revoke linux
./aspire-wg revoke mac
kill $(cat serve.pid)
```

## If something does not work

| Problem | What to check |
|---|---|
| `join` cannot reach the relay | Is the relay running? Is TCP 51821 open? |
| `expose` or `connect` cannot reach the relay | Is UDP 51820 open? Run `~/aspire-wg status`. |
| `connect` lists nothing | Is `expose` still running? Is the site running (`aspire describe`)? Wait a little. |
| The Mac refuses to start the program | Run `xattr -d com.apple.quarantine ~/aspire-wg`. |
