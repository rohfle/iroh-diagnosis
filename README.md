# irohdiag

Terminal chat over [iroh](https://iroh.computer) for diagnosing what happens inside a connection: address discovery, relays, holepunching, path changes, and QUIC stats.

## Use

```bash
cargo build --release

# host: prints a ticket, optionally writes it to a file
irohdiag --ticket-file ticket.txt host

# join: read that ticket
irohdiag --ticket-file ticket.txt join
# or: irohdiag join <ticket>
```

Type a line to send it. Ctrl-C / Ctrl-D exits.

Chat goes to **stdout**; diagnostics to **stderr**. `--log trace` or `-v`/`-vv` for more.

## Flags

| Flag | Effect |
|---|---|
| `--ticket-file PATH` | host writes the ticket, join reads it |
| `--stats-interval N` | QUIC path/connection stats every N seconds (0 = off) |
| `--direct-only` | require a direct path; close if relay is selected |
| `--keepalive N` | app datagram keepalive every N seconds (default 10, 0 = off) |
| `--qlog DIR` | packet-level qlog traces |
| `--no-relay` / `--relay URL` | disable relays / use a custom relay |
| `-v`, `-vv`, `--log FILTER` | iroh debug logs, full trace, custom filter |

## License

MIT
