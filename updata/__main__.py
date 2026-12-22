"""Entry point: `python3 -m updata`."""

import os

from .app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("UPDATA_PORT", "8099"))
    debug = os.environ.get("UPDATA_DEBUG", "") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug, threaded=True)