# Relay, server and consumer in LXC, without root

Needs `lxc`, `passt`, `uidmap` and Go installed, and your user in `/etc/subuid` and `/etc/subgid`.
Root inside a container is an unprivileged user on the host. Run all steps in one bash shell, from the repository root.

## 1. Containers

```bash
P=/var/tmp/awg-$USER; mkdir -p $P
read _ U UN < <(grep "^$USER:" /etc/subuid | tr : ' ')
read _ G GN < <(grep "^$USER:" /etc/subgid | tr : ' ')
printf 'lxc.idmap = u 0 %s %s\nlxc.idmap = g 0 %s %s\nlxc.net.0.type = empty\nlxc.apparmor.profile = unconfined\n' $U $UN $G $GN > $P/conf
(cd src/aspire-wg && CGO_ENABLED=0 go build -o $P/aspire-wg ./cmd/aspire-wg)
run() { systemd-run --user --scope -q -p Delegate=yes "$@"; }
in_() { local c=$1; shift; lxc-attach -P $P -n $c --clear-env -v HOME=/root -v PATH=/root/.aspire/bin:/usr/local/bin:/usr/bin:/bin -v DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 -- bash -ec "$*"; }

for c in relay server consumer; do
  run lxc-create -P $P -f $P/conf -n $c -t download -- -d ubuntu -r noble -a $(dpkg --print-architecture)
  run lxc-start -P $P -n $c
  lxc-wait -P $P -n $c -s RUNNING
  ports="-t none -u none"
  [ $c = relay ] && ports="-t 127.0.0.1/51821 -u 127.0.0.1/51820"
  pasta -q --config-net --no-netns-quit -P /tmp/awg-$c.pid $ports -T none -U none \
    --map-host-loopback 169.254.1.1 $(lxc-info -P $P -n $c -pH)
  in_ $c 'cat >/usr/local/bin/aspire-wg; chmod 755 /usr/local/bin/aspire-wg' < $P/aspire-wg
  in_ $c 'rm /etc/resolv.conf; echo nameserver 1.1.1.1 >/etc/resolv.conf'
done
```

The containers reach the relay at `169.254.1.1` (the host's loopback). Nothing is opened to your network.

## 2. Relay

```bash
in_ relay 'aspire-wg init intermediate --endpoint 169.254.1.1:51820
  systemd-run -q -u serve -E HOME=/root aspire-wg serve'
```

## 3. Join the server and the consumer

```bash
for r in server consumer; do
  cmd=$(in_ relay "aspire-wg invite --role $r" | grep -o 'aspire-wg join .*')
  in_ $r "${cmd/<name>/$r}"
done
```

## 4. Server: create, run and share the web site

```bash
in_ server 'apt-get -qq update; apt-get -qq install -y curl ca-certificates xz-utils
  a=$(uname -m | sed "s/x86_64/x64/; s/aarch64/arm64/")
  u=https://nodejs.org/dist/latest-v24.x
  f=$(curl -fsSL $u/SHASUMS256.txt | grep -o "node-v[0-9.]*-linux-$a.tar.xz")
  curl -fsSL $u/$f | tar -xJ -C /usr/local --strip-components=1
  curl -fsSL https://aspire.dev/install.sh | bash'
in_ server 'aspire new aspire-ts-starter -n demo -o /root/demo --non-interactive --suppress-agent-init
  cd /root/demo; aspire run --detach --non-interactive
  systemd-run -q -u expose -E HOME=/root -E PATH=$PATH -E DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
    --working-directory=/root/demo aspire-wg expose'
```

## 5. Consumer: open the site

```bash
in_ consumer 'systemd-run -q -u connect -E HOME=/root aspire-wg connect'
in_ consumer 'until journalctl -u connect -o cat | grep -q 127.0.0.1; do sleep 2; done; sleep 5'
in_ consumer 'journalctl -u connect -o cat'
in_ consumer 'for p in $(journalctl -u connect -o cat | grep -o "127.0.0.1:[0-9]*" | sort -u); do
  echo "$p $(curl -s -o /dev/null -w "%{http_code}" http://$p/)"; done'
```

The front end answers `200`, the API `404` on `/`.

## 6. Remove everything

```bash
in_ server 'cd /root/demo; aspire stop --non-interactive'
for c in relay server consumer; do
  lxc-stop -P $P -n $c; run lxc-destroy -P $P -n $c
  kill $(cat /tmp/awg-$c.pid); rm /tmp/awg-$c.pid
done
rm -rf $P
```
