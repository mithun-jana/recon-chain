from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Dict, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import IntegrityError
from fastapi.responses import FileResponse
from sqlmodel import Session, select
from pydantic import BaseModel

from app.auth import auth_enabled, require_api_key
from app.database import get_session, init_db, engine
from app.models import (
    Asset, Project, Scan, ScanConfig, ScanStatus, Wordlist, ScanRead, AssetType,
)
from app.orchestrator import ReconOrchestrator, get_stage_progress, clear_stage_progress
from app.tools import dir_fuzz
from app.wordlists import save_uploaded_wordlist

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("recon.api")

app = FastAPI(title="Recon Chain API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    init_db()
    logger.info("recon-chain API started (auth %s)", "ENABLED" if auth_enabled() else "DISABLED - local dev only")


_scan_tasks: Dict[int, asyncio.Task] = {}


async def _execute_scan(scan_id: int, config: ScanConfig):
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        orchestrator = ReconOrchestrator(session, scan, config)
        await orchestrator.run()


@app.get("/health")
def health():
    return {"status": "ok", "auth_enabled": auth_enabled()}


@app.post("/scans", response_model=ScanRead, dependencies=[Depends(require_api_key)])
async def create_scan(
    config: ScanConfig,
    session: Session = Depends(get_session),
    name: Optional[str] = None,
    project_id: Optional[int] = None,
):
    stages_json = json.dumps([
        s.value if hasattr(s, "value") else str(s)
        for s in config.enabled_stages
    ])

    scan = Scan(
        project_id=project_id,
        name=name or config.target,
        target=config.target,
        scope_mode=config.scope_mode,
        config_json=config.model_dump(mode="json"),
        status=ScanStatus.queued,
        enabled_stages=stages_json,
    )
    session.add(scan)
    session.commit()
    session.refresh(scan)

    task = asyncio.create_task(_execute_scan(scan.id, config))
    _scan_tasks[scan.id] = task
    task.add_done_callback(lambda t, sid=scan.id: _scan_tasks.pop(sid, None))

    return scan


@app.post("/scans/{scan_id}/stop", dependencies=[Depends(require_api_key)])
async def stop_scan(scan_id: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    if scan.status in (ScanStatus.completed, ScanStatus.failed):
        raise HTTPException(400, "scan is already finished")

    from app.orchestrator import _running_scans
    orchestrator = _running_scans.get(scan_id)
    if orchestrator:
        orchestrator.stop()

    task = _scan_tasks.get(scan_id)
    if task and not task.done():
        task.cancel()

    scan.status = ScanStatus.failed
    scan.error = "Stopped by user"
    scan.finished_at = datetime.now(timezone.utc)
    session.add(scan)
    session.commit()
    return {"status": "stopped"}


@app.delete("/scans", dependencies=[Depends(require_api_key)])
def clear_scans(
    session: Session = Depends(get_session),
    project_id: Optional[int] = Query(None, description="only clear scans belonging to this project; omit to clear unassigned scans only"),
):
    query = select(Scan)
    if project_id is not None:
        query = query.where(Scan.project_id == project_id)
    scans = session.exec(query).all()
    deleted = 0
    skipped_running = 0
    for scan in scans:
        if scan.status in (ScanStatus.running, ScanStatus.queued):
            skipped_running += 1
            continue
        for asset in session.exec(select(Asset).where(Asset.scan_id == scan.id)).all():
            session.delete(asset)
        session.delete(scan)
        deleted += 1
    session.commit()
    return {"deleted": deleted, "skipped_running": skipped_running}


@app.delete("/scans/{scan_id}", dependencies=[Depends(require_api_key)])
def delete_scan(scan_id: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    if scan.status in (ScanStatus.running, ScanStatus.queued):
        raise HTTPException(400, "stop the scan before deleting it")
    for asset in session.exec(select(Asset).where(Asset.scan_id == scan_id)).all():
        session.delete(asset)
    session.delete(scan)
    session.commit()
    return {"deleted": True}


@app.get("/scans", response_model=list[ScanRead], dependencies=[Depends(require_api_key)])
def list_scans(session: Session = Depends(get_session)):
    return session.exec(select(Scan).order_by(Scan.created_at.desc())).all()


@app.get("/scans/{scan_id}", response_model=ScanRead, dependencies=[Depends(require_api_key)])
def get_scan(scan_id: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")
    return scan


@app.get("/scans/{scan_id}/assets", response_model=list[Asset], dependencies=[Depends(require_api_key)])
def get_assets(
    scan_id: int,
    session: Session = Depends(get_session),
    type: Optional[str] = None,
    stage: Optional[str] = None,
    source: Optional[str] = None,
    status_code: Optional[str] = None,
    search: Optional[str] = Query(None),
    tech: Optional[str] = Query(None),
    min_severity: Optional[str] = Query(None),
    is_new: Optional[bool] = None,
    since_id: Optional[int] = Query(None),
):
    query = select(Asset).where(Asset.scan_id == scan_id)

    if type:
        type_list = [t.strip() for t in type.split(",") if t.strip()]
        enum_list = []
        for t in type_list:
            try:
                enum_list.append(AssetType(t))
            except ValueError:
                pass
        if len(enum_list) == 1:
            query = query.where(Asset.type == enum_list[0])
        elif enum_list:
            query = query.where(Asset.type.in_(enum_list))

    if stage:
        query = query.where(Asset.stage == stage)
    if source:
        query = query.where(Asset.source == source)
    if is_new is not None:
        query = query.where(Asset.is_new == is_new)
    if since_id is not None:
        query = query.where(Asset.id > since_id)
    if search:
        query = query.where(Asset.value.contains(search))

    assets = session.exec(query.order_by(Asset.id)).all()

    if status_code:
        statuses = set()
        for s in status_code.split(","):
            s = s.strip()
            if s.isdigit():
                statuses.add(int(s))
        if statuses:
            assets = [a for a in assets if int(a.meta.get("status_code", -1) or -1) in statuses]

    if tech:
        assets = [a for a in assets if tech.lower() in [t.lower() for t in a.meta.get("tech", [])]]
    if min_severity:
        order = {"info": 0, "medium": 1, "high": 2}
        threshold = order.get(min_severity, 0)
        assets = [a for a in assets if order.get(a.meta.get("severity", "info"), 0) >= threshold]

    return assets


@app.get("/scans/{scan_id}/summary", dependencies=[Depends(require_api_key)])
def get_summary(scan_id: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    assets = session.exec(select(Asset).where(Asset.scan_id == scan_id)).all()
    by_type: dict[str, int] = {}
    for a in assets:
        by_type[a.type] = by_type.get(a.type, 0) + 1
    return {
        "scan_id": scan_id,
        "status": scan.status if scan else None,
        "total_assets": len(assets),
        "by_type": by_type,
        "max_asset_id": max((a.id for a in assets), default=0),
    }


# NEW: unified live-progress endpoint (all stages + dir_fuzz)
@app.get("/scans/{scan_id}/progress", dependencies=[Depends(require_api_key)])
def get_scan_progress(scan_id: int, session: Session = Depends(get_session)):
    scan = session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "scan not found")

    stage_prog = get_stage_progress(scan_id)
    fuzz_prog = dir_fuzz.get_progress(scan_id)

    # If the scan is finished but registry was cleared, synthesize a terminal state
    if not stage_prog and scan.status in (ScanStatus.completed, ScanStatus.failed):
        stage_prog = {
            "stage": None,
            "detail": "completed" if scan.status == ScanStatus.completed else (scan.error or "failed"),
            "assets": scan.asset_count,
            "updated_at": None,
        }

    return {
        "active": scan.status in (ScanStatus.running, ScanStatus.queued) or stage_prog is not None,
        "status": scan.status,
        "asset_count": scan.asset_count,
        "stage": stage_prog,
        "dir_fuzz": fuzz_prog if fuzz_prog else None,
    }


# Kept for backward compatibility
@app.get("/scans/{scan_id}/dir_fuzz_progress", dependencies=[Depends(require_api_key)])
def get_dir_fuzz_progress(scan_id: int):
    progress = dir_fuzz.get_progress(scan_id)
    if not progress:
        return {"active": False}
    return {"active": True, **progress}


@app.get("/assets/{asset_id}/screenshot", dependencies=[Depends(require_api_key)])
def get_screenshot(asset_id: int, session: Session = Depends(get_session)):
    asset = session.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "asset not found")
    screenshot_path = asset.meta.get("screenshot_path")
    if not screenshot_path:
        raise HTTPException(404, "no screenshot found for this asset")
    return FileResponse(screenshot_path, media_type="image/png")


@app.post("/wordlists", response_model=Wordlist, dependencies=[Depends(require_api_key)])
async def upload_wordlist(
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
):
    content = await file.read()
    if not content:
        raise HTTPException(400, "uploaded file is empty")
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(400, "wordlist too large (10MB limit)")
    record = save_uploaded_wordlist(session, file.filename or "wordlist.txt", content)
    logger.info("wordlist uploaded: %s (%d lines)", record.wordlist_id, record.line_count)
    return record


@app.get("/wordlists", response_model=list[Wordlist], dependencies=[Depends(require_api_key)])
def list_wordlists(session: Session = Depends(get_session)):
    return session.exec(select(Wordlist).order_by(Wordlist.uploaded_at.desc())).all()


@app.post("/projects", response_model=Project, dependencies=[Depends(require_api_key)])
def create_project(name: str, description: Optional[str] = None, session: Session = Depends(get_session)):
    name = name.strip()
    if not name:
        raise HTTPException(400, "Project name cannot be empty")
    project = Project(name=name, description=description)
    session.add(project)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, f"A project named '{name}' already exists")
    session.refresh(project)
    return project


@app.get("/projects", response_model=list[Project])
def list_projects(session: Session = Depends(get_session)):
    return session.exec(select(Project)).all()


@app.get("/projects/{project_id}/scans", response_model=list[ScanRead])
def list_project_scans(project_id: int, session: Session = Depends(get_session)):
    return session.exec(select(Scan).where(Scan.project_id == project_id)).all()


@app.delete("/projects/{project_id}", dependencies=[Depends(require_api_key)])
def delete_project(project_id: int, session: Session = Depends(get_session)):
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")

    scans = session.exec(select(Scan).where(Scan.project_id == project_id)).all()
    deleted_scans = 0
    for scan in scans:
        if scan.status in (ScanStatus.running, ScanStatus.queued):
            raise HTTPException(400, f"Stop scan '{scan.name or scan.target}' before deleting this project")
        for asset in session.exec(select(Asset).where(Asset.scan_id == scan.id)).all():
            session.delete(asset)
        session.delete(scan)
        deleted_scans += 1

    session.delete(project)
    session.commit()
    return {"status": "deleted", "scans_deleted": deleted_scans}


class ProjectRename(BaseModel):
    name: str


@app.patch("/projects/{project_id}", response_model=Project, dependencies=[Depends(require_api_key)])
def rename_project(
    project_id: int,
    payload: ProjectRename,
    session: Session = Depends(get_session),
):
    project = session.get(Project, project_id)
    if not project:
        raise HTTPException(404, "Project not found")
    new_name = payload.name.strip()
    if not new_name:
        raise HTTPException(400, "Project name cannot be empty")
    if new_name == project.name:
        return project
    project.name = new_name
    session.add(project)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, f"A project named '{new_name}' already exists")
    session.refresh(project)
    return project
