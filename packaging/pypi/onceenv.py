"""Take this machine's secrets from a onceenv server at startup.

Prefer `onceenv run --remote -- python app.py` where you can: then the machine
token was never in this process at all.
"""
import json
import os
import shutil
import subprocess
import sysconfig

__all__ = ["load"]


def _binary():
    name = "onceenv.exe" if os.name == "nt" else "onceenv"
    p = os.path.join(sysconfig.get_path("scripts"), name)  # where pip put it
    p = p if os.path.isfile(p) else shutil.which(name)
    if not p:
        raise RuntimeError("the onceenv binary was not found")
    return p


def load(binary=None, args=(), override=False):
    """Put the secrets in os.environ and return them as a dict."""
    out = subprocess.run([binary or _binary(), "fetch", *args], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, check=True).stdout
    os.environ.pop("ONCEENV_TOKEN", None)  # so that children do not inherit it
    values = json.loads(out)
    for k, v in values.items():
        if override or k not in os.environ:
            os.environ[k] = v
    return values
