"""Strict TLS probes using public CA bytes, without creating target files."""
import json
import ssl
import sys
import urllib.error
import urllib.request

data = json.load(sys.stdin)
context = ssl.create_default_context(cadata=data['ca'])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                    urllib.request.HTTPSHandler(context=context), NoRedirect())
try:
    with opener.open(data['url'], timeout=15) as response:
        status = response.status
        if data.get('cluster_id'):
            raw = response.read(1048577)
            value = json.loads(raw)
            if len(raw) > 1048576 or not isinstance(value, dict) or value.get('cluster_id') != data['cluster_id']:
                raise SystemExit('Client endpoint belongs to a different cluster')
except urllib.error.HTTPError as error:
    status = error.code
except (OSError, ValueError):
    raise SystemExit('TLS/network probe failed') from None
if status not in data['allowed']:
    raise SystemExit('Endpoint returned an unexpected HTTP status')
print('Strict TLS endpoint probe passed')
