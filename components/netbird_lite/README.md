# netbird_lite

A NetBird client for ESP32 as an ESP-IDF component: the device joins your
[NetBird](https://netbird.io) network as a regular peer, reachable under its NetBird IP without
port forwarding or a public IP.

This is a fork of [netbird-lite](https://github.com/insight-it-gmbh/netbird-esp32) by Insight-IT
GmbH with direct peer-to-peer connections and up to 32 peers. Documentation:
https://github.com/mrGreazly/netbird-esp32

## Usage

```c
#include "netbird_lite.h"

ESP_ERROR_CHECK(nvs_flash_init());          /* the WireGuard key is stored in NVS */
/* bring up Wi-Fi or Ethernet and wait for an IP address */
nbl_config_t cfg = {
    .management_url = "https://netbird.example.com",
    .setup_key      = "XXXXXXXX-...",          /* for registration and re-registration */
    .hostname       = "esp32-demo",            /* NULL: "esp32-<MAC>" */
};
ESP_ERROR_CHECK(nbl_start(&cfg));            /* returns once the tasks run; on the first start
                                                it generates the key first (~20 s) */
```

Once connected, the device has a normal lwIP interface with its NetBird address: sockets,
`esp_http_server` and MQTT work over it unchanged. Options are under `idf.py menuconfig` ->
*netbird-lite*; a complete example app is in `examples/basic` of the repository.

## Limits

- Direct connections over ICE (UDP port 51820), no TURN: without a direct path, traffic goes
  through your NetBird relay. TLS relays only.
- IPv4 only. No DNS, routes, exit nodes, SSH or lazy connections. Setup-key login only.
- Inbound filtering only. Policy rules with port ranges (other than a single port) do not reach
  the device.
- At most `CONFIG_NBL_MAX_PEERS` peers (default 8, up to 32, about 3 KB of RAM each).

## License

Apache-2.0, see `LICENSE`. If you distribute netbird-lite or a modified version, keep the `NOTICE`
file with it. Third-party code and its licences: `THIRD_PARTY_NOTICES.md`.

Copyright 2026 Insight-IT GmbH (original), with modifications by mrGreazly.

netbird-lite is not affiliated with or endorsed by NetBird GmbH.
