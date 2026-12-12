# Art-Net Monitor

A passive Art-Net monitor for macOS with a live browser dashboard. Built for watching
QLab send Art-Net to Capture, but it works with any Art-Net controller and node.

It captures with `tcpdump`, so it never binds UDP 6454 and can't take packets away from
the receiving app. A single Python file, standard library only (Python 3.8+).

![Art-Net Monitor dashboard in demo mode: QLab sending two universes to Capture](docs/screenshot.png)

*The dashboard in `--demo` mode, with simulated QLab → Capture traffic.*

## What it shows

- **Connections**: each sender → receiver pair, shown as three steps: **Poll** (the sender
  looks for nodes with ArtPoll) → **Reply** (the node answers with ArtPollReply) → **DMX**
  (ArtDmx flowing, with a live packet rate). Art-Net has no real handshake, so this is the
  closest thing to "the connection coming up".
- **Devices**: every sender and node. On macOS the capture records which app sent each
  packet, so QLab and Capture appear separately even when they share a Mac and its IPs.
- **DMX streams**: per universe (net:sub:uni and port-address), with packets/s, totals,
  lost packets (from Art-Net sequence numbers), channel count and time since the last packet.
- **DMX levels**: a live 512-channel grid for the selected stream.
- **Event log**: discovery, nodes answering, streams starting, going quiet, resuming, and
  sequence gaps.
- Packets per second over the last 2 minutes, and a list of the most recent raw packets.

## Run it

```bash
python3 artnet_monitor.py
```

Then open <http://127.0.0.1:8642/>. `tcpdump` needs admin rights, so `sudo` asks for your
Mac password in the terminal. The default interface, `pktap,all`, covers every interface
including loopback, so it works whether QLab and Capture are on one Mac or two.

| Option | Meaning |
| --- | --- |
| `--iface en0` | Capture on one interface only (`lo0` for same-Mac traffic). |
| `--port 8642` | Dashboard port. |
| `--idle 4` | Seconds without packets before a stream is marked quiet. |
| `--demo` | Simulated QLab → Capture traffic, no capture and no sudo. |
| `--replay file.pcap` | Replay a saved capture (pcap or pcapng). |
| `--speed 1` | Replay speed multiplier (`0` = as fast as possible). |

## Notes

- If QLab only sends DMX when levels change, streams show as quiet between cues. Raise
  `--idle` if that's noisy.
- Lost-packet counts need the sender to number its packets (Art-Net sequence ≠ 0).
- If no Poll/Reply steps appear, the sender isn't doing Art-Net discovery; DMX still shows.

## License

MIT. See [LICENSE](LICENSE).
