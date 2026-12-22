"""Entry point: `python3 -m updata`."""

import argparse
import os

from . import __version__
from .app import create_app
from .hosts import load_hosts


def main() -> None:
    ap = argparse.ArgumentParser(prog="updata", description="fleet update UI")
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("UPDATA_PORT", "8099")))
    ap.add_argument("--bind", default=os.environ.get("UPDATA_BIND", "0.0.0.0"))
    ap.add_argument("--debug", action="store_true",
                    default=os.environ.get("UPDATA_DEBUG") == "1")
    args = ap.parse_args()

    hosts = load_hosts()
    app = create_app()
    names = ", ".join(h.name for h in hosts)
    print(f"updata v{__version__} — http://{args.bind}:{args.port} "
          f"({len(hosts)} hosts: {names})", flush=True)
    app.run(host=args.bind, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()