# SPDX-License-Identifier: Apache-2.0
"""Print a device's serial log for a while, optionally resetting it first.

A minimal stand-in for `idf.py monitor` on a machine without ESP-IDF (for example when building
in Docker). Needs pyserial, which comes with esptool.

Usage: python tools/serial_log.py <port> <seconds> [reset]
"""
import sys
import time

import serial

port, seconds = sys.argv[1], float(sys.argv[2])
reset = len(sys.argv) > 3 and sys.argv[3] == "reset"
s = serial.Serial(port, 115200, timeout=0.5)
if reset:
    s.dtr = False
    s.rts = True
    time.sleep(0.1)
    s.rts = False
end = time.time() + seconds
while time.time() < end:
    data = s.read(4096)
    if data:
        sys.stdout.write(data.decode("utf-8", "replace"))
        sys.stdout.flush()
s.close()
