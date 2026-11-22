"""Project endpoints. MOCK on Day 1; database rows on Day 2-3."""
from typing import List

from fastapi import APIRouter, status

from .. import mock_data
from ..schemas import Project, ProjectCreate

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("", response_model=List[Project])
def list_projects():
    return [mock_data.PROJECT]


@router.post("", response_model=Project, status_code=status.HTTP_201_CREATED)
def create_project(body: ProjectCreate):
    return {**mock_data.PROJECT, "name": body.name}
