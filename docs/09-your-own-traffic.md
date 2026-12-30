# Testing on your own traffic

The model learned from one network in 2022. The most convincing test is traffic you recorded
yourself. It takes about an hour, and the captures stay on your computer: git ignores them, and
they should never be shared, because they show which servers you talk to.

## Record

1. Install [Wireshark](https://www.wireshark.org/).
2. Close every app and browser tab, and pause cloud sync, so that little else is talking.
3. Open Wireshark and double-click your network interface (usually Wi-Fi).
4. Use **one** app for about five minutes, the way you normally would.
5. Stop the capture and save it as `own/<app>.pcapng`, for example `own/youtube.pcapng`. Use the
   names in [`apps.py`](../ml/src/wiretell_ml/apps.py). For a second recording of the same app, add
   a number: `own/youtube.2.pcapng`.
6. Repeat for eight to twelve apps. Quit the previous app each time.

Good first choices are YouTube, Netflix, Spotify, WhatsApp, Instagram, Zoom, GitHub, Google Drive
and Steam.

## Score

```sh
cd ml && uv run wiretell-ml own ../own
```

It prints, for each app, how many connections were named correctly, how many were called unknown
and the most common mistake.

## Reading the result

- Expect lower scores than on the test set. Apps have changed since 2022, and QUIC now carries a
  lot of traffic that used TLS over TCP in the training data.
- Not every connection in `youtube.pcapng` belongs to YouTube. Ads, fonts and system updates are in
  there too, so 100% is not possible.
- If several apps score badly, that is drift, and `docs/06-drift.md` covers what to do about it.
