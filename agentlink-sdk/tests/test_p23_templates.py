"""Static validation of P23 proxy/scheduling templates."""
import plistlib
from pathlib import Path

SDK = Path(__file__).resolve().parent.parent
PROXY = SDK / "deploy" / "proxy"
SCHED = SDK / "deploy" / "scheduling"


def test_nginx_template_has_streaming_rate_limit_and_allowlist():
    text = (PROXY / "nginx-agentlink.conf.template").read_text(encoding="utf-8")
    assert "proxy_buffering off" in text
    assert "proxy_cache off" in text
    assert "limit_req_zone" in text and "limit_req zone=" in text
    assert "allow 10.0.0.0/8" in text and "deny all" in text
    assert "location /v1/events" in text and "location /v1/ws" in text


def test_caddy_template_has_streaming_and_allowlist_example():
    text = (PROXY / "Caddyfile.template").read_text(encoding="utf-8")
    assert "flush_interval -1" in text
    assert "client_ip" in text
    assert "rate_limit" in text  # documented plugin example
    assert "handle /v1/events*" in text and "handle /v1/ws*" in text


def test_launchd_templates_parse_and_cron_has_all_jobs():
    for name in ("ai.agentlink.healthcheck.plist.template",
                 "ai.agentlink.backup.plist.template"):
        data = plistlib.loads((SCHED / name).read_bytes())
        assert data["Label"].startswith("ai.agentlink.")
        assert data["ProgramArguments"]
    cron = (SCHED / "agentlink.cron.template").read_text(encoding="utf-8")
    assert "healthcheck.py" in cron and "rotate_logs.py" in cron
    assert "backup-encrypted.sh" in cron
    backup = (SCHED / "backup-encrypted.sh.template").read_text(encoding="utf-8")
    assert "gpg" in backup and "--cipher-algo AES256" in backup
    assert "rm -rf" not in backup
