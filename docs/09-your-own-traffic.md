# Testing on your own traffic

The most convincing test is traffic you recorded yourself. The captures stay on your computer: git
ignores them, and they should never be shared, because they show which sites you visit.

## Record

1. Install [Wireshark](https://www.wireshark.org/).
2. Close the apps and tabs you want to test. The model judges how connections begin, so a tab that is
   already open gives it nothing to work with.
3. Open Wireshark and double-click your network interface (usually Wi-Fi).
4. Open the sites and apps, and use each for a minute.
5. Stop the capture and save it in a folder called `own`, for example `own/monday.pcapng`.

## Score

Open the file on the website, or run:

```sh
cd ml && uv run wiretell-ml own ../own
```

The site names inside the capture say which app each connection really belonged to. The command prints,
for each app, how many connections were named correctly, how many were called unknown and the most
common mistake.

## Reading the result

- Expect lower scores than on the test set. The training data comes from one network in the Czech
  Republic, and the newest of it is from April 2025.
- One page opens many connections: ads, fonts, sign-in and other companies' services. They are listed
  too, and most of them are not the site you typed.
- Some browsers hide the site name (Encrypted Client Hello). Those connections still get a guess, but it
  cannot be checked.
- If several apps score badly, that is drift, and `docs/06-drift.md` covers what to do about it.
