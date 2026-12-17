"""Web Beta console page served by the standalone gateway."""
import contextlib
import os
import sys
import tempfile

import pytest
import threading
from pathlib import Path

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SDK)
sys.path.insert(0, os.path.join(SDK, "tools"))

from gateway_server import make_server  # noqa: E402
from test_realtime import req  # noqa: E402


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="agentlink-beta-") as d:
        yield Path(d)


@contextlib.contextmanager
def running(tmp_path):
    srv = make_server("127.0.0.1", 0, db_path=str(tmp_path / "gateway.db"))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=5)


def test_web_beta_page_uses_realtime_events(tmp_path):
    with running(tmp_path) as port:
        st, body, headers = req(port, "GET", "/beta")
        assert st == 200
        assert "text/html" in headers.get("Content-Type", "")
        assert "AgentLink Web Beta" in body
        assert "new EventSource(url)" in body
        assert "'/v1/events?token='" in body
        assert "/v1/channels" in body
        assert "/v1/messages/inbox" in body


def test_web_beta_html_escapes_untrusted_values(tmp_path):
    """Security: untrusted event/channel/message values must escape HTML."""
    with running(tmp_path) as port:
        st, body, _ = req(port, "GET", "/beta")
        assert st == 200
        assert "function esc(" in body           # escape helper present
        assert ".replace(/&/g,'&amp;')" in body  # escapes ampersand
        assert ".replace(/\"/g,'&quot;')" in body  # escapes quotes
        # No raw innerHTML interpolation of unescaped untrusted fields remains.
        assert "box.innerHTML='<b>'+esc(" in body
        assert "esc(c.channel_id)" in body and "esc(c.name)" in body
        assert "esc((m.envelope||{}).sender" in body
        assert "esc(text)" in body
