"""Фабрика типовых CRUD-роутеров с проверкой ролей и журналом аудита."""

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel
from sqlalchemy import String, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .db import get_db
from .deps import audit, operator, viewer
from .models import User


def crud_router(
    *,
    prefix: str,
    model: type,
    in_schema: type[BaseModel],
    update_schema: type[BaseModel],
    out_schema: type[BaseModel],
    object_type: str,
    tags: list[str],
    filters: dict[str, tuple[Any, type]] | None = None,
    order_by: Any = None,
    apply: Callable[[Session, Any, dict], None] | None = None,
    serialize: Callable[[Session, Any], dict] | None = None,
    search_columns: list[Any] | None = None,
    guard: Callable[[User, Any, dict], None] | None = None,
) -> APIRouter:
    """guard(user, объект или None при создании, данные) — дополнительная проверка прав; бросает HTTPException."""
    router = APIRouter(prefix=prefix, tags=tags)
    filters = filters or {}

    def _apply(db: Session, obj: Any, data: dict) -> None:
        if apply:
            apply(db, obj, data)
        else:
            for k, v in data.items():
                setattr(obj, k, v)

    def _out(db: Session, obj: Any):
        if serialize:
            return serialize(db, obj)
        return out_schema.model_validate(obj)

    def _commit(db: Session) -> None:
        try:
            db.commit()
        except IntegrityError as e:
            db.rollback()
            raise HTTPException(
                409, "Такая запись уже существует или ссылка на несуществующий объект"
            ) from e

    @router.get("", summary=f"Список: {object_type}")
    def list_items(
        request: Request,
        response: Response,
        q: str | None = Query(None, max_length=200),
        limit: int = Query(1000, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        db: Session = Depends(get_db),
        _: User = Depends(viewer),
    ):
        stmt = select(model)
        for param, (column, typ) in filters.items():
            raw = request.query_params.get(param)
            if raw is None or raw == "":
                continue
            if typ is bool:
                val: Any = raw.lower() in ("1", "true", "yes")
            elif raw == "null":
                stmt = stmt.where(column.is_(None))
                continue
            else:
                try:
                    val = typ(raw)
                except ValueError:
                    raise HTTPException(
                        422, f"Параметр {param}: некорректное значение"
                    ) from None
            stmt = stmt.where(column == val)
        if q:
            cols = search_columns or [
                c for c in model.__table__.columns if isinstance(c.type, String)
            ]
            stmt = stmt.where(or_(*[c.ilike(f"%{q}%") for c in cols]))
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        if order_by is not None:
            stmt = stmt.order_by(order_by)
        rows = db.scalars(stmt.offset(offset).limit(limit)).all()
        response.headers["X-Total-Count"] = str(total)
        return [_out(db, r) for r in rows]

    @router.get("/{item_id}", summary=f"Получить: {object_type}")
    def get_item(
        item_id: int, db: Session = Depends(get_db), _: User = Depends(viewer)
    ):
        obj = db.get(model, item_id)
        if obj is None:
            raise HTTPException(404, "Не найдено")
        return _out(db, obj)

    @router.post("", status_code=201, summary=f"Создать: {object_type}")
    def create_item(
        payload: in_schema,
        request: Request,
        db: Session = Depends(get_db),
        user: User = Depends(operator),
    ):
        obj = model()
        data = payload.model_dump()
        if guard:
            guard(user, None, data)
        _apply(db, obj, data)
        if hasattr(obj, "source") and not getattr(obj, "source", None):
            obj.source = "manual"
        db.add(obj)
        try:
            db.flush()
        except IntegrityError as e:
            db.rollback()
            raise HTTPException(
                409, "Такая запись уже существует или ссылка на несуществующий объект"
            ) from e
        audit(db, user, "create", object_type, obj.id, _jsonable(data), request)
        _commit(db)
        db.refresh(obj)
        return _out(db, obj)

    @router.patch("/{item_id}", summary=f"Изменить: {object_type}")
    def update_item(
        item_id: int,
        payload: update_schema,
        request: Request,
        db: Session = Depends(get_db),
        user: User = Depends(operator),
    ):
        obj = db.get(model, item_id)
        if obj is None:
            raise HTTPException(404, "Не найдено")
        data = payload.model_dump(exclude_unset=True)
        # null для обязательного поля — ошибка ввода (422), а не сбой базы (500)
        nulls = [
            k
            for k, v in data.items()
            if v is None
            and k in model.__table__.columns
            and not model.__table__.columns[k].nullable
        ]
        if nulls:
            raise HTTPException(422, f"Поле не может быть пустым: {', '.join(nulls)}")
        if guard:
            guard(user, obj, data)
        before = {k: _jsonable(getattr(obj, k, None)) for k in data if hasattr(obj, k)}
        _apply(db, obj, data)
        # позиция на карте меняется часто — не засоряем аудит
        if set(data) - {"map_x", "map_y"}:
            audit(
                db,
                user,
                "update",
                object_type,
                obj.id,
                {"before": before, "after": _jsonable(data)},
                request,
            )
        _commit(db)
        db.refresh(obj)
        return _out(db, obj)

    @router.delete("/{item_id}", status_code=204, summary=f"Удалить: {object_type}")
    def delete_item(
        item_id: int,
        request: Request,
        db: Session = Depends(get_db),
        user: User = Depends(operator),
    ):
        obj = db.get(model, item_id)
        if obj is None:
            raise HTTPException(404, "Не найдено")
        name = (
            getattr(obj, "name", None)
            or getattr(obj, "prefix", None)
            or getattr(obj, "ip", None)
        )
        db.delete(obj)
        audit(db, user, "delete", object_type, item_id, {"name": name}, request)
        _commit(db)
        return Response(status_code=204)

    return router


def _jsonable(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    return str(v)
