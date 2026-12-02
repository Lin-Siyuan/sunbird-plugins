# sunbird-plugins

Cross-platform plugins for **Discord Sunbird** (Desktop & Android).

## Clean Social Links (`clean-social-links.js`)

Two-way privacy shield that strips tracking parameters (`?s=`, `?t=`, `?igsh=`, `?srtk=`, `?si=`, `utm_*`, `fbclid`, `gclid`, etc.) from outgoing and incoming links inside Discord:

- **Zero-Query Policy** on Instagram, Threads, X/Twitter, TikTok, Facebook, Reddit, LinkedIn, Pinterest, Spotify, Twitch, Snapchat, and embed-fixer mirrors (`fixupx.com`, `kkinstagram.com`, `tnktok.com`, `rxddit.com`, etc.), while preserving canonical Instagram/Threads trailing slashes.
- **Smart YouTube Filter** stripping share telemetry (`si`, `feature`, `pp`) while preserving `v`, `t`, `start`, `list`, `index`, and `search_query` on `/results`.
- **Outgoing & Incoming Coverage:** Composer sends, message edits, thread starts, incoming gateway messages/forwards, loaded chat history, and clickable embed URLs, plus **Copy Clean Link** action and `/clean` slash command.
- **Cross-Platform Pure QuickJS:** Zero DOM or desktop-only dependencies.

### Install via Sunbird `+ URL` (Android or Desktop)

1. Open **Discord -> Settings -> Sunbird -> Plugins**.
2. Tap **`+ URL`**.
3. Paste:
   ```
   https://raw.githubusercontent.com/Lin-Siyuan/sunbird-plugins/main/clean-social-links.js
   ```
4. Enable **Clean Social Links**.
