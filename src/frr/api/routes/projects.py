from uuid import uuid4

from fastapi import APIRouter, Depends

from frr.api.dependencies import require_user
from frr.api.schemas import ProjectCreate, ProjectResponse

router = APIRouter()

_PROJECTS: dict[str, ProjectResponse] = {}


@router.post("", response_model=ProjectResponse)
def create_project(payload: ProjectCreate, _: dict = Depends(require_user)) -> ProjectResponse:
    project = ProjectResponse(id=str(uuid4()), name=payload.name, asset_name=payload.asset_name)
    _PROJECTS[project.id] = project
    return project


@router.get("", response_model=list[ProjectResponse])
def list_projects(_: dict = Depends(require_user)) -> list[ProjectResponse]:
    return list(_PROJECTS.values())

