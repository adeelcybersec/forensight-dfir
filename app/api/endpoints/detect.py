import logging
import uuid
from datetime import datetime, timedelta
from threading import Event, Lock, Thread
from typing import Dict

from fastapi import APIRouter, BackgroundTasks

from app.core.config import settings
from app.services.alert_service import save_alerts
from app.services.detection_engine import detect_threats
from app.services.forensics import collect_evidence_for_alert
from app.services.packet_sniffer import capture_packets
from app.services.response_engine import handle_alerts

router = APIRouter()
logger = logging.getLogger(__name__)

_tasks: Dict[str, Dict] = {}
_task_lock = Lock()
_TASK_TTL = timedelta(hours=6)
_MAX_TASKS = 100
_monitor_stop = Event()
_monitor_thread: Thread | None = None
_monitor_state: Dict[str, object] = {
    "running": False,
    "started_at": None,
    "last_cycle_at": None,
    "last_result": None,
}
_recent_alerts: Dict[tuple, datetime] = {}


def _set_task(task_id: str, status: str, result=None):
    with _task_lock:
        _tasks[task_id] = {
            "status": status,
            "result": result,
            "updated_at": datetime.utcnow().isoformat(),
        }
        _prune_tasks()


def _get_task(task_id: str):
    with _task_lock:
        return _tasks.get(task_id)


def _prune_tasks():
    cutoff = datetime.utcnow() - _TASK_TTL
    stale_ids = []

    for task_id, data in _tasks.items():
        updated_at = data.get("updated_at")
        if not updated_at:
            continue
        try:
            if datetime.fromisoformat(updated_at) < cutoff:
                stale_ids.append(task_id)
        except ValueError:
            stale_ids.append(task_id)

    for task_id in stale_ids:
        _tasks.pop(task_id, None)

    overflow = len(_tasks) - _MAX_TASKS
    if overflow > 0:
        ordered = sorted(_tasks.items(), key=lambda item: item[1].get("updated_at", ""))
        for task_id, _ in ordered[:overflow]:
            _tasks.pop(task_id, None)


def _filter_recent_alerts(alerts):
    now = datetime.utcnow()
    cooldown = timedelta(seconds=settings.alert_cooldown_seconds)
    expired = [key for key, seen_at in _recent_alerts.items() if now - seen_at > cooldown]

    for key in expired:
        _recent_alerts.pop(key, None)

    filtered = []
    for alert in alerts:
        key = (
            alert.get("type"),
            alert.get("rule"),
            alert.get("src") or alert.get("host"),
            str(alert.get("dst") or alert.get("port")),
        )
        if key in _recent_alerts:
            continue
        _recent_alerts[key] = now
        filtered.append(alert)
    return filtered


def _run_pipeline(task_id: str, dedupe_recent: bool = False):
    packet_data = capture_packets(settings.packet_capture_limit)
    alerts = detect_threats(packet_data=packet_data)
    if dedupe_recent:
        alerts = _filter_recent_alerts(alerts)

    evidence = []
    actions = []
    if alerts:
        save_alerts(alerts, run_id=task_id)
        evidence = collect_evidence_for_alert(
            alert_id=task_id,
            alerts=alerts,
            packet_data=packet_data,
        )
        actions = handle_alerts(alerts)

    return {
        "alerts_found": len(alerts),
        "evidence_collected": len(evidence),
        "alerts": alerts,
        "evidence": evidence,
        "actions": actions,
        "packet_source": packet_data[0].get("capture_source", "unknown") if packet_data else "unavailable",
        "packets_captured": len(packet_data),
    }


def _run_detection_job(task_id: str):
    try:
        _set_task(task_id, "RUNNING")
        result = _run_pipeline(task_id, dedupe_recent=False)
        _set_task(task_id, "SUCCESS", result)
    except Exception as exc:
        logger.error(f"[Detect] Task {task_id} failed: {exc}")
        _set_task(task_id, "FAILURE", str(exc))


def _monitor_loop():
    _monitor_state["running"] = True
    _monitor_state["started_at"] = datetime.utcnow().isoformat()
    _monitor_stop.clear()

    while not _monitor_stop.is_set():
        task_id = f"monitor-{uuid.uuid4()}"
        try:
            result = _run_pipeline(task_id, dedupe_recent=True)
            _monitor_state["last_cycle_at"] = datetime.utcnow().isoformat()
            _monitor_state["last_result"] = {
                "task_id": task_id,
                **result,
            }
        except Exception as exc:
            logger.error(f"[DetectMonitor] Cycle failed: {exc}")
            _monitor_state["last_cycle_at"] = datetime.utcnow().isoformat()
            _monitor_state["last_result"] = {"status": "error", "detail": str(exc)}

        _monitor_stop.wait(settings.monitor_interval_seconds)

    _monitor_state["running"] = False


@router.get("/detect")
def run_detection(background_tasks: BackgroundTasks):
    task_id = str(uuid.uuid4())
    _set_task(task_id, "PENDING")
    background_tasks.add_task(_run_detection_job, task_id)
    return {"status": "queued", "task_id": task_id}


@router.get("/detect/status/{task_id}")
def get_status(task_id: str):
    task = _get_task(task_id)
    if task is None:
        return {"task_id": task_id, "status": "NOT_FOUND", "result": None}
    return {"task_id": task_id, **task}


@router.post("/detect/monitor/start")
def start_monitor():
    global _monitor_thread
    if _monitor_thread and _monitor_thread.is_alive():
        return {"status": "already_running", **_monitor_state}

    _monitor_thread = Thread(target=_monitor_loop, daemon=True)
    _monitor_thread.start()
    return {"status": "started", **_monitor_state}


@router.post("/detect/monitor/stop")
def stop_monitor():
    global _monitor_thread
    _monitor_stop.set()
    if _monitor_thread and _monitor_thread.is_alive():
        _monitor_thread.join(timeout=1)
    if not (_monitor_thread and _monitor_thread.is_alive()):
        _monitor_state["running"] = False
    return {"status": "stopping", **_monitor_state}


@router.get("/detect/monitor/status")
def monitor_status():
    return _monitor_state
