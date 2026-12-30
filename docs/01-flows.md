# From packets to flows

A **flow** is every packet exchanged between the same two endpoints over one connection. Wiretell
keeps the first 30 packets that carry data and stores three things about each: its size, its
direction and the time since the previous one.

## Decisions

- **Handshake and empty ACK packets are skipped.** They are nearly the same for every app, and the
  training data leaves them out. Keeping them would make live traffic look different from training.
- **Sizes come from packet headers, not captured bytes.** Many captures cut packets short.
- **The first sender is the client,** unless the first packet seen is a SYN-ACK or comes from port 443,
  which only servers do.
- **Only encrypted web traffic gets an answer,** which means port 443. The model has learned nothing
  else, and used to give app names to name lookups and printer searches.
- **A connection that was already open gets no answer.** The model judges how connections begin. TCP
  shows a beginning with a SYN, and QUIC with the first bit of the packet.
- **A flow ends** after 65 seconds of silence or 300 seconds in total, or when a new SYN reuses its
  ports.
- **State has a fixed size and features are integers,** because eBPF has no heap and no floats.

## The site name, as a check

A browser sends the name of the site in the clear when it opens a connection. In TLS it is plain text.
In QUIC it is wrapped in encryption whose key can be worked out from the packet itself, as the standard
describes. `classify` and the website read that name and show it **next to** the model's guess, so
anyone can see when the guess is wrong. The model never gets it, and the kernel program does not read it.

Why not simply use the name? Often you can, and it is more accurate. The point of the project is what
still leaks without it, which matters more as Encrypted Client Hello starts to hide the name.

## How it is tested

- 400 generated flows (TCP and UDP, IPv4 and IPv6, with and without VLAN tags) must come back
  exactly, from pcap and from pcapng.
- The same packets go through NFStream, an established library, and the sizes must match.
- The site name reader must open the sample packet printed in the QUIC standard (RFC 9001), and names
  split over packets that arrive out of order.
- 20,000 corrupted captures must not crash the parser, because the demo accepts files from anyone.

## Questions to expect

- *Why not use ports or IP addresses?* They let a model memorise servers. It then fails when a
  service moves, and looks far better in tests than it is.
- *Why 30 packets?* It matches the public dataset. How few are really needed is measured later.
- *Can encryption hide this?* Padding and dummy traffic can, at a cost. That is measured too.
