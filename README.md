# nss_rayfish

FreeBSD NSS module for resolving `*.ray` names through Rayfish DNS.

- DNS server used by this module: `100.100.100.53`
- Queries are handled by this module **only** for hostnames ending in `.ray`
- Non-`.ray` hostnames are passed through to the next NSS source

## Build

```sh
make clean
make
```

## Install

```sh
install -d -o root -g wheel -m 755 /usr/local/lib
install -o root -g wheel -m 555 nss_rayfish.so.1 /usr/local/lib/nss_rayfish.so.1
```

## Configure `/etc/nsswitch.conf`

Edit `/etc/nsswitch.conf` and update the `hosts` line to include `rayfish`.

Example:

```conf
hosts: files rayfish dns
```

`rayfish` should appear before `dns` so `.ray` lookups are handled by this module first.

## Test

```sh
getent hosts example.ray
ping -c 1 example.ray
```

## Notes

- `host`/`drill` are DNS tools and will bypass NSS.
- `getent`, `ping`, and standard libc resolver users exercise NSS/nsswitch behavior.
