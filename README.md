![Copyright ev0lve Digital](https://img.shields.io/badge/Copyright-ev0lve%20Digital-blue) ![GitHub License](https://img.shields.io/github/license/HvH-gg/CSGO-LegacyFix) ![Issues](https://img.shields.io/github/issues/HvH-gg/CSGO-LegacyFix) ![Downloads](https://img.shields.io/github/downloads/HvH-gg/CSGO-LegacyFix/total) ![Stars](https://img.shields.io/github/stars/HvH-gg/CSGO-LegacyFix)

# [HvH.gg](https://hvh.gg) CS:GO LegacyFix (1.8.0)

LegacyFix is a Metamod:Source plugin for legacy CS:GO servers. It adds server-side security fixes without replacing game files. The [CSGO Legacy Downloader](https://github.com/HvH-gg/CSGO-LegacyDownloader) also bundles the plugin in its server releases.

# Features

- Fix the server-side ListenEvents event-mask bug
- Block unsafe outgoing messages and client file upload requests
- Check connectionless challenge packets
- Check local `.mdl` files before advertising them to clients
- Optional mode to disable FastDL
- Let HvH.gg detect that the plugin answered a Scout check

# Requirements

- Legacy CS:GO dedicated server (Linux or Windows, x86)
- [Metamod:Source](https://www.sourcemm.net/) 1.10 or newer

# Install

1. Install Metamod:Source on your server.
2. Download `legacyfix-plugin-linux.zip` or `legacyfix-plugin-windows.zip` from the [latest release](https://github.com/HvH-gg/CSGO-LegacyFix/releases).
3. Extract the `addons` folder into your server's `csgo/` folder.
4. Edit `csgo/addons/legacyfix/legacyfix.cfg` if needed.
5. Restart the server and run `meta list` in its console. Look for **CSGO Legacy Vuln Patch**.

# Config

Edit `addons/legacyfix/legacyfix.cfg` and restart the server to apply changes.

```text
egress = 1
local_mdl = 1
disable_fastdl = 0
```

- `egress`: check outgoing messages and challenge packets
- `local_mdl`: check local model files
- `disable_fastdl`: set to `1` only if your server does not need FastDL; requires `egress = 1`

An invalid or missing config prevents the plugin from loading.

# Notes

- FastDL can serve model bytes different from the server's local files. Keep `disable_fastdl = 0` if your custom models need FastDL; local model checks then cannot cover those remote bytes.
- The newer guards still need live validation across the 2016, 2018, 2020, and 2023 CS:GO builds. The 2019 build is outside that test set for now.
- The HvH.gg **LegacyFix** badge means a Scout check detected a plugin response. A server owner can imitate that response, so the badge does not certify server safety.

# Build from source

See [BUILDING.md](BUILDING.md).

# Credits

- [HvH.gg](https://hvh.gg)
- [Metamod:Source](https://www.sourcemm.net/)

# Buy us a coffee

If you like our work, consider [buying us a coffee](https://hvh.gg/plugins).
