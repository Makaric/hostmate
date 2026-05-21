from __future__ import annotations

import argparse
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if SCRIPTS.is_dir():
    sys.path.insert(0, str(SCRIPTS))

from render_dashboard_preview import render_dashboard_preview


class DashboardPreviewHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def build_preview_url(host: str, port: int, page: str = "dashboard-preview.html") -> str:
    host_for_url = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{host_for_url}:{port}/{page.lstrip('/')}"


def create_preview_server(output_dir: Path, host: str, port: int) -> ThreadingHTTPServer:
    resolved_output_dir = output_dir.resolve()
    if not resolved_output_dir.is_dir():
        raise FileNotFoundError(f"Dashboard preview directory does not exist: {resolved_output_dir}")
    handler = partial(DashboardPreviewHandler, directory=str(resolved_output_dir))
    return ThreadingHTTPServer((host, port), handler)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Serve the HostMate dashboard preview over localhost HTTP.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "dist" / "dashboard-preview",
        help="Directory containing dashboard-preview.html.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host. Default: 127.0.0.1.")
    parser.add_argument("--port", type=int, default=8879, help="Bind port. Default: 8879.")
    parser.add_argument("--no-render", action="store_true", help="Serve the existing preview without regenerating it first.")
    parser.add_argument("--no-reference", action="store_true", help="Do not write dashboard-reference.html when rendering.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.no_render:
        render_dashboard_preview(args.output_dir, write_reference=not args.no_reference)

    server = create_preview_server(args.output_dir, args.host, args.port)
    host, port = server.server_address[:2]
    print(f"Serving HostMate dashboard preview: {build_preview_url(str(host), int(port))}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping HostMate dashboard preview server.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
