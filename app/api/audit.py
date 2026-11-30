"""Audit log read endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import CurrentUser, current_user, db, paging
from app.audit_integrity import verify_chain

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(
    request: Request,
    entity: str | None = Query(None, max_length=128),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    _: CurrentUser = Depends(current_user),
) -> dict:
    """Newest first. ``entity`` filters exactly, e.g. ``incident:5``."""
    where, params = ("WHERE entity = %s", [entity]) if entity else ("", [])
    limit, offset = paging(page, page_size)
    with db(request) as conn:
        total = conn.execute(f"SELECT count(*) AS n FROM audit_log {where}", params).fetchone()["n"]  # noqa: S608
        columns = "seq, ts, actor, action, entity, old_value, new_value, reason, entry_hash"
        query = f"SELECT {columns} FROM audit_log {where} ORDER BY seq DESC LIMIT %s OFFSET %s"  # noqa: S608
        items = conn.execute(query, [*params, limit, offset]).fetchall()
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.get("/verify")
def verify_audit(request: Request, _: CurrentUser = Depends(current_user)) -> dict:
    """Walk the hash chain and compare it with the anchors kept outside the database.

    Always 200: ``valid`` says whether the chain is intact; otherwise ``first_bad_seq`` and ``problem``
    (hash_mismatch, broken_link, missing_entry, anchor_mismatch) say where and how it was changed.
    """
    with db(request) as conn:
        result = verify_chain(conn, request.app.state.anchor_store)
    return result.to_dict()
