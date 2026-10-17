"""In-memory modules from builder-authenticated literal sources; no installations.

_SOURCES, NODE, CANARY_ACTION, CANARY_SOURCE_BINDING, EXPECTED_EVIDENCE and
COHORT_SIZE are supplied by the controller builder. No request can select them.
This is deliberately not an import/search path mechanism.
metadata/CNI/guard/entry form one target namespace to preserve their native
observation seams; API, Store and the transaction adapter have separate globals.
"""

import hashlib
import sys
import types


def _module(name, source, inputs=None):
    module = types.ModuleType(name)
    module.__dict__.update(inputs or {})
    # dataclasses consult the module while defining their classes.
    sys.modules[name] = module
    exec(compile(source, "<" + name + ">", "exec"), module.__dict__)
    return module


_reader = _SOURCES["reader"]
if hashlib.sha256(_reader.encode("utf-8")).hexdigest() != "9409bc5d0348293b62a27edb3705fa6f3868e4fc4558aa8422af366861013bc9":
    raise ValueError("native-reader-source")
native_io = _module("platform_calico_mtu_reader", _reader)
readonly = _module("platform_calico_mtu_readonly", _SOURCES["readonly"])
readonly.install_readonly_call(native_io)
canary_api = _module("platform_calico_mtu_api", _SOURCES["api"], {"NODE": NODE, "COHORT_SIZE": COHORT_SIZE})


def _load_target(namespace):
    store = _module("platform_calico_mtu_store", _SOURCES["store"])
    native = _module("platform_calico_mtu_native", _SOURCES["native"], {
        "NODE": NODE, "Store": store.Store, "StoreError": store.StoreError})
    namespace.update(canary_store=store, canary_native=native)
    native_io.MAX_OUTPUT = 2 * 1024 * 1024
    for name in ("metadata", "cni", "guard", "entry"):
        exec(compile(_SOURCES[name], "<calico-mtu-" + name + ">", "exec"), namespace)
