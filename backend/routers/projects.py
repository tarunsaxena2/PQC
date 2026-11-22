"""Project endpoints. Every user sees only their own projects."""
from typing import List

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models
from ..db import get_db
from ..deps import get_current_user
from ..schemas import Project, ProjectCreate

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("", response_model=List[Project])
def list_projects(user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    stmt = select(models.Project).where(models.Project.owner_id == user.id).order_by(models.Project.id)
    return db.scalars(stmt).all()


@router.post("", response_model=Project, status_code=status.HTTP_201_CREATED)
def create_project(body: ProjectCreate, user: models.User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    project = models.Project(owner_id=user.id, name=body.name.strip())
    db.add(project)
    db.commit()
    db.refresh(project)
    return project
