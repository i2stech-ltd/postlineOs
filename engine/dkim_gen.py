#!/usr/bin/env python3
"""Compatibility wrapper (spec name). DKIM generation happens in deploy.sh.
This script prints the DKIM TXT value for the configured sending domain.
"""
_ENGINE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _ENGINE_DIR.parent
for _p in (str(_ROOT_DIR), str(_ENGINE_DIR)):
    if _p not in __import__('sys').path:
        __import__('sys').path.insert(0, _p)
try:
    from engine.common import load_env, sending_domain
except ImportError:
    from common import load_env, sending_domain
from cf_provisioner import read_dkim_value

if __name__ == "__main__":
    env = load_env()
    print(read_dkim_value(sending_domain(env)))
