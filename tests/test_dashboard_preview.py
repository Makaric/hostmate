from __future__ import annotations

import importlib.util
import threading
import urllib.request
from pathlib import Path


def load_preview_module():
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "render_dashboard_preview.py"
    spec = importlib.util.spec_from_file_location("render_dashboard_preview", script_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_preview_server_module():
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "serve_dashboard_preview.py"
    spec = importlib.util.spec_from_file_location("serve_dashboard_preview", script_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dashboard_preview_renderer_writes_self_contained_reference(tmp_path: Path) -> None:
    module = load_preview_module()

    written = module.render_dashboard_preview(tmp_path)

    preview = tmp_path / "dashboard-preview.html"
    reference = tmp_path / "dashboard-reference.html"
    assert written == [preview, reference]
    assert preview.read_text(encoding="utf-8") == reference.read_text(encoding="utf-8")

    html = preview.read_text(encoding="utf-8")
    assert "Self-contained HostMate dashboard reference" in html
    assert '<style>' in html
    assert '<script>' in html
    assert "/static/style.css" not in html
    assert "/static/dashboard.js" not in html
    assert 'id="operator-inbox"' in html
    assert 'id="detected-surfaces"' in html
    assert 'data-theme-choice="dusk"' in html
    assert 'data-language-choice="ru"' in html
    assert "VPN-related services are present" in html
    assert "openvpn 2.6.6-1 -&gt; 2.6.7-1" in html
    assert ".mission-strip .sequence-label" in html


def test_dashboard_preview_server_serves_preview_over_localhost(tmp_path: Path) -> None:
    module = load_preview_server_module()
    preview = tmp_path / "dashboard-preview.html"
    preview.write_text("<!doctype html><title>HostMate preview</title>", encoding="utf-8")

    server = module.create_preview_server(tmp_path, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = module.build_preview_url("127.0.0.1", server.server_port)
        with urllib.request.urlopen(url, timeout=5) as response:
            body = response.read().decode("utf-8")
        assert response.status == 200
        assert "HostMate preview" in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_dashboard_preview_server_requires_existing_directory(tmp_path: Path) -> None:
    module = load_preview_server_module()
    missing_dir = tmp_path / "missing"

    try:
        module.create_preview_server(missing_dir, "127.0.0.1", 0)
    except FileNotFoundError as exc:
        assert str(missing_dir.resolve()) in str(exc)
    else:
        raise AssertionError("Expected missing preview directory to fail.")


def test_dashboard_script_persists_collapsible_state_and_hash_navigation() -> None:
    script = (Path(__file__).resolve().parents[1] / "static" / "dashboard.js").read_text(encoding="utf-8")

    assert "hostmate.dashboard.collapsible." in script
    assert "restoreCollapsibleState(details)" in script
    assert "saveCollapsibleState(details)" in script
    assert "revealHashTarget" in script
    assert "window.addEventListener('hashchange'" in script
    assert "window.history.pushState" in script
