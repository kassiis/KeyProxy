"""Local administration. Only the service account should run this."""
import argparse
import getpass
import hashlib
import json
import os
import re
import secrets
import sys
import warnings
from pathlib import Path
from urllib.parse import urlsplit


def config(file=Path(__file__).with_name("apis.json")):
    result = {}
    for api in json.loads(file.read_text(encoding="utf-8-sig")):
        name = api["name"]
        url = urlsplit(api["base_url"])
        fmt = api["auth_format"]
        if not (
            re.fullmatch(r"[a-z][a-z0-9_-]*", name) and name not in result
            and re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9_-]+)*", api["base_url"])
            and url.hostname and url.port != 0
            and re.fullmatch(r"[A-Za-z0-9-]+", api["auth_header"])
            and api["auth_header"].lower() not in {
                "host", "connection", "content-length", "transfer-encoding", "upgrade",
                "accept", "accept-encoding", "content-type", "proxy-authorization", "te", "trailer",
            }
            and re.fullmatch(r"[ -~]*", fmt) and fmt.count("{key}") == 1
            and isinstance(api["function"], str)
            and isinstance(api["allowed_methods"], list) and api["allowed_methods"]
            and set(api["allowed_methods"]) <= {"GET", "POST", "PUT", "PATCH", "DELETE"}
            and isinstance(api["allowed_paths"], list) and api["allowed_paths"]
            and all(re.fullmatch(r"[\w-]+(?:\.[\w-]+)*(?:/[\w-]+(?:\.[\w-]+)*)*", p, re.ASCII)
                    for p in api["allowed_paths"])
            and type(api["daily_limit"]) is int and api["daily_limit"] > 0
        ):
            raise ValueError("Invalid API definition")
        result[name] = api
    return result


def state_dir():
    folder = Path(os.environ["LOCALAPPDATA"]) / "KeyProxy"
    folder.mkdir(exist_ok=True)
    return folder


def vault():
    from keyring.backends.Windows import WinVaultKeyring
    return WinVaultKeyring()


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments. Enter keys only at the hidden prompt.\n")


def main(args=None, store=None, folder=None):
    apis = config()
    parser = SafeParser()
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("add", "remove", "list", "token"):
        sub = commands.add_parser(action)
        if action in ("add", "remove"):
            sub.add_argument("name", choices=apis.keys())
    cmd = parser.parse_args(args)
    if cmd.action == "token":
        token = secrets.token_urlsafe(32)
        target = (folder or state_dir()) / "token.sha256"
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(hashlib.sha256(token.encode()).digest())
        tmp.replace(target)
        print(token)
        return

    store = store or vault()
    if cmd.action == "list":
        for name in apis:
            if store.get_password("KeyProxy/" + name, name):
                print(name)
        return
    service = "KeyProxy/" + cmd.name
    if cmd.action == "remove":
        store.delete_password(service, cmd.name)
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass("API key: ")
        if not re.fullmatch(r"[!-~]+", key):
            sys.exit("Expected a nonempty ASCII key without spaces.")
        store.set_password(service, cmd.name, key)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Operation failed. Check configuration, console and Windows vault availability.")
