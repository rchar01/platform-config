"""Bounded compressed Python transport; request JSON remains on stdin."""

import base64
import sys
import zlib

encoded = sys.argv.pop(1)
if len(encoded) > 98304:
    raise SystemExit(1)
decoder = zlib.decompressobj()
source = decoder.decompress(base64.b64decode(encoded, validate=True), 2097153)
if len(source) > 2097152 or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
    raise SystemExit(1)
exec(compile(source, "<fixed-calico-mtu-canary>", "exec"))
