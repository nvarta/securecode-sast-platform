"""Project routes - CRUD plus per-project rollups."""

from __future__ import annotations

import re
from typing import List

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.core.exceptions import ConflictError, NotFoundError
from app.models.scan import Project, Scan, Vulnerability
from app.models.user import User
from app.schemas import ProjectCreate, ProjectResponse, ProjectUpdate

router = APIRouter()


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "project"


def _owned_project(db: Session, project_id: int, user: User) -> Project:
    project = db.get(Project, project_id)
    if project is None or (project.owner_id != user.id and not user.is_admin):
        raise NotFoundError("Project not found")
    return project


def _decorate(db: Session, project: Project) -> ProjectResponse:
    scan_ids = select(Scan.id).where(Scan.project_id == project.id)
    scan_count = db.execute(select(func.count(Scan.id)).where(Scan.project_id == project.id)).scalar() or 0
    vuln_count = (
        db.execute(select(func.count(Vulnerability.id)).where(Vulnerability.scan_id.in_(scan_ids))).scalar() or 0
    )
    return ProjectResponse(
        id=project.id,
        name=project.name,
        slug=project.slug,
        description=project.description,
        repository_url=project.repository_url,
        language=project.language,
        default_branch=project.default_branch,
        is_archived=project.is_archived,
        owner_id=project.owner_id,
        created_at=project.created_at,
        scan_count=scan_count,
        vulnerability_count=vuln_count,
    )


@router.get("", response_model=List[ProjectResponse])
@router.get("/", response_model=List[ProjectResponse], include_in_schema=False)
def list_projects(
    include_archived: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ProjectResponse]:
    stmt = select(Project).where(Project.owner_id == user.id)
    if not include_archived:
        stmt = stmt.where(Project.is_archived.is_(False))
    projects = db.execute(stmt.order_by(Project.created_at.desc())).scalars().all()
    return [_decorate(db, project) for project in projects]


@router.post("", response_model=ProjectResponse, status_code=201)
def create_project(
    payload: ProjectCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> ProjectResponse:
    slug = _slugify(payload.name)
    clash = db.execute(
        select(Project).where(Project.owner_id == user.id, Project.slug == slug)
    ).scalar_one_or_none()
    if clash:
        raise ConflictError("A project with that name already exists")
    project = Project(
        name=payload.name,
        slug=slug,
        description=payload.description,
        repository_url=payload.repository_url,
        language=payload.language,
        default_branch=payload.default_branch,
        owner_id=user.id,
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    return _decorate(db, project)


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> ProjectResponse:
    return _decorate(db, _owned_project(db, project_id, user))


@router.patch("/{project_id}", response_model=ProjectResponse)
def update_project(
    project_id: int,
    payload: ProjectUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectResponse:
    project = _owned_project(db, project_id, user)
    data = payload.model_dump(exclude_unset=True)
    if "name" in data:
        data["slug"] = _slugify(data["name"])
    for field, value in data.items():
        setattr(project, field, value)
    db.commit()
    db.refresh(project)
    return _decorate(db, project)


@router.delete("/{project_id}", status_code=204, response_class=Response)
def delete_project(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    project = _owned_project(db, project_id, user)
    db.delete(project)
    db.commit()
    return Response(status_code=204)
