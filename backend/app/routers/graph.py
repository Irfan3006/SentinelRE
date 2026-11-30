from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.engines.graph_engine import expand_graph_node, export_graphml, get_graph_payload
from app.models.investigation import Investigation
from app.schemas import GraphExpandRequest


router = APIRouter(prefix="/api/graph", tags=["VTGraph Explorer"])


@router.get("/{investigation_id}")
def get_investigation_graph(
    investigation_id: int,
    node_types: str | None = Query(default=None, description="Comma-separated node types"),
    min_severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    types_list = [t.strip() for t in node_types.split(",") if t.strip()] if node_types else None
    return get_graph_payload(db, investigation_id, node_types=types_list, min_severity=min_severity, search_query=search)


@router.post("/expand")
def expand_node_endpoint(payload: GraphExpandRequest, db: Session = Depends(get_db)):
    inv = db.query(Investigation).filter(Investigation.id == payload.investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return expand_graph_node(db, payload.investigation_id, payload.node_key)


@router.get("/{investigation_id}/export")
def export_graph_data(
    investigation_id: int,
    fmt: str = Query(default="json", pattern="^(json|graphml)$"),
    db: Session = Depends(get_db),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    if fmt == "graphml":
        xml_data = export_graphml(db, investigation_id)
        return Response(
            content=xml_data,
            media_type="application/xml",
            headers={"Content-Disposition": f'attachment; filename="{inv.case_code}_graph.graphml"'},
        )
    data = get_graph_payload(db, investigation_id)
    return JSONResponse(
        content=data,
        headers={"Content-Disposition": f'attachment; filename="{inv.case_code}_graph.json"'},
    )
