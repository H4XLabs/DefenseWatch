import asyncio
import time

import pytest

from defensewatch.config import DedupConfig, DetectionConfig
from defensewatch.database import get_db
from defensewatch.dedup import set_dedup_config
from defensewatch.models import HTTPEvent, SSHEvent
from defensewatch.watchers.handlers import HTTPLogHandler, SSHLogHandler


@pytest.mark.asyncio
async def test_ssh_handler_dedup_updates_existing_row(test_db, mock_manager):
    set_dedup_config(DedupConfig(enabled=True, ssh_window_seconds=60))
    handler = SSHLogHandler(
        "/tmp/auth.log",
        asyncio.get_running_loop(),
        mock_manager,
        DetectionConfig(),
    )
    ts = time.time()
    event = SSHEvent(
        timestamp=ts,
        event_type="failed_password",
        username="root",
        source_ip="10.0.0.1",
        source_port=12345,
        auth_method="password",
        hostname="host",
        pid=100,
        raw_line="line1",
        service_port=22,
    )

    await handler._store_and_broadcast(event)
    await handler._store_and_broadcast(
        SSHEvent(**{**event.__dict__, "id": None, "timestamp": ts + 1, "raw_line": "line2"})
    )

    db = get_db()
    rows = await db.execute_fetchall(
        "SELECT COUNT(*), MAX(event_count), MAX(timestamp) FROM ssh_events"
    )
    assert rows[0][0] == 1
    assert rows[0][1] == 2
    assert rows[0][2] == ts + 1
    assert mock_manager.broadcast.await_count == 1


@pytest.mark.asyncio
async def test_http_handler_dedup_updates_existing_row(test_db, mock_manager):
    set_dedup_config(DedupConfig(enabled=True, http_window_seconds=60))
    handler = HTTPLogHandler(
        "/tmp/access.log",
        asyncio.get_running_loop(),
        mock_manager,
        DetectionConfig(),
    )
    ts = time.time()
    event = HTTPEvent(
        timestamp=ts,
        source_ip="10.0.0.2",
        method="GET",
        path="/wp-login.php",
        http_version="HTTP/1.1",
        status_code=404,
        response_bytes=100,
        referer=None,
        user_agent="curl/8.0",
        vhost=None,
        attack_types=["cms_probe"],
        severity="medium",
        raw_line="line1",
        service_port=80,
        ua_class="library",
    )

    await handler._store_and_broadcast(event)
    await handler._store_and_broadcast(
        HTTPEvent(**{**event.__dict__, "id": None, "timestamp": ts + 1, "raw_line": "line2"})
    )

    db = get_db()
    rows = await db.execute_fetchall(
        "SELECT COUNT(*), MAX(event_count), MAX(timestamp) FROM http_events"
    )
    assert rows[0][0] == 1
    assert rows[0][1] == 2
    assert rows[0][2] == ts + 1
    assert mock_manager.broadcast.await_count == 1
