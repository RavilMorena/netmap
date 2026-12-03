"""Инвентарь: площадки, устройства, интерфейсы, VLAN, подсети, IP-адреса, связи."""

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..crud import crud_router
from ..discovery.vulns import PLATFORM_NAMES, VULNS
from ..discovery.vulns import check as check_firmware
from ..db import get_db
from ..deps import audit, operator, viewer
from ..models import (
    VLAN,
    Alert,
    ArpEntry,
    ChangeEvent,
    Device,
    Interface,
    IPAddress,
    Link,
    MacEntry,
    Prefix,
    Route,
    Site,
    User,
)
from ..settings_store import get_discovery_settings
from ..schemas import (
    ChangeOut,
    DeviceIn,
    DeviceOut,
    DeviceUpdate,
    InterfaceIn,
    InterfaceOut,
    InterfaceUpdate,
    IPIn,
    IPOut,
    IPUpdate,
    LinkIn,
    LinkOut,
    LinkUpdate,
    PrefixIn,
    PrefixOut,
    PrefixUpdate,
    SiteIn,
    SiteOut,
    SiteUpdate,
    VLANIn,
    VLANOut,
    VLANUpdate,
)

router = APIRouter()


router.include_router(
    crud_router(
        prefix="/sites",
        model=Site,
        in_schema=SiteIn,
        update_schema=SiteUpdate,
        out_schema=SiteOut,
        object_type="site",
        tags=["Площадки"],
        order_by=Site.name,
    )
)


def _device_guard(user: User, dev: Device | None, data: dict) -> None:
    """Опрос устройства идёт со всеми учётными данными SNMP/SSH. Поэтому включать опрос и менять адрес
    опрашиваемого устройства может только администратор — иначе оператор направил бы секреты на свой хост.
    """
    if user.role == "admin":
        return
    turns_on = data.get("managed") is True and (dev is None or not dev.managed)
    moves = (
        dev is not None
        and dev.managed
        and "primary_ip" in data
        and data["primary_ip"] != dev.primary_ip
    )
    if turns_on or moves:
        raise HTTPException(
            403,
            "Включать опрос и менять адрес опрашиваемого устройства может только администратор",
        )


router.include_router(
    crud_router(
        prefix="/devices",
        model=Device,
        in_schema=DeviceIn,
        update_schema=DeviceUpdate,
        out_schema=DeviceOut,
        object_type="device",
        tags=["Устройства"],
        order_by=Device.name,
        guard=_device_guard,
        filters={
            "site_id": (Device.site_id, int),
            "role": (Device.role, str),
            "status": (Device.status, str),
            "managed": (Device.managed, bool),
            "is_known": (Device.is_known, bool),
            "platform": (Device.platform, str),
        },
        search_columns=[
            Device.name,
            Device.primary_ip,
            Device.model,
            Device.manufacturer,
            Device.chassis_id,
            Device.notes,
        ],
    )
)


@router.get(
    "/firmware",
    tags=["Устройства"],
    summary="Уязвимости и устаревшие версии ПО по всем устройствам",
)
def firmware(db: Session = Depends(get_db), _: User = Depends(viewer)):
    s = get_discovery_settings(db)
    out = []
    for d in db.scalars(
        select(Device).where(Device.os_version != "").order_by(Device.name)
    ):
        found = check_firmware(d.platform, d.os_version, s.firmware_min_versions)
        out.append(
            {
                "device_id": d.id,
                "name": d.name,
                "platform": d.platform,
                "os_version": d.os_version,
                "findings": [f.__dict__ for f in found],
            }
        )
    return {
        "devices": out,
        "rules": [
            {
                "id": v.id,
                "platform": PLATFORM_NAMES.get(v.platform, v.platform),
                "cvss": v.cvss,
                "title": v.title,
                "fixed": v.fixed,
                "url": v.url,
            }
            for v in VULNS
        ],
        "min_versions": s.firmware_min_versions,
        "enabled": s.firmware_check,
    }


@router.get(
    "/devices/{device_id}/details", tags=["Устройства"], summary="Карточка устройства"
)
def device_details(
    device_id: int, db: Session = Depends(get_db), _: User = Depends(viewer)
):
    d = db.get(Device, device_id)
    if d is None:
        raise HTTPException(404, "Не найдено")
    if_ids = [i.id for i in d.interfaces]
    links = (
        db.scalars(
            select(Link).where(
                or_(Link.a_interface_id.in_(if_ids), Link.b_interface_id.in_(if_ids))
            )
        ).all()
        if if_ids
        else []
    )
    neighbors = []
    for l in links:
        mine, other = (
            (l.a_interface, l.b_interface)
            if l.a_interface.device_id == d.id
            else (l.b_interface, l.a_interface)
        )
        neighbors.append(
            {
                "link_id": l.id,
                "kind": l.kind,
                "local_interface": mine.name,
                "remote_device_id": other.device_id,
                "remote_device": other.device.name,
                "remote_interface": other.name,
                "last_seen": l.last_seen,
            }
        )
    ifname = {i.id: i.name for i in d.interfaces}
    fw = get_discovery_settings(db)
    return {
        "device": DeviceOut.model_validate(d),
        "firmware": [
            f.__dict__
            for f in check_firmware(d.platform, d.os_version, fw.firmware_min_versions)
        ],
        "site": d.site.name if d.site else None,
        "interfaces": [_iface_out(i) for i in d.interfaces],
        "ip_addresses": [
            IPOut.model_validate(x)
            for x in db.scalars(
                select(IPAddress)
                .where(IPAddress.device_id == d.id)
                .order_by(IPAddress.ip)
            )
        ],
        "neighbors": sorted(neighbors, key=lambda n: n["local_interface"]),
        "mac_table": [
            {
                "mac": m.mac,
                "vid": m.vid,
                "interface": ifname.get(m.interface_id, ""),
                "last_seen": m.last_seen,
            }
            for m in db.scalars(
                select(MacEntry)
                .where(MacEntry.device_id == d.id)
                .order_by(MacEntry.mac)
            )
        ],
        "arp_table": [
            {
                "ip": a.ip,
                "mac": a.mac,
                "interface": a.interface_name,
                "last_seen": a.last_seen,
            }
            for a in db.scalars(
                select(ArpEntry).where(ArpEntry.device_id == d.id).order_by(ArpEntry.ip)
            )
        ],
        "routes": [
            {
                "destination": r.destination,
                "next_hop": r.next_hop,
                "interface": r.interface_name,
                "protocol": r.protocol,
            }
            for r in db.scalars(
                select(Route).where(Route.device_id == d.id).order_by(Route.destination)
            )
        ],
        "changes": [
            ChangeOut.model_validate(c)
            for c in db.scalars(
                select(ChangeEvent)
                .where(ChangeEvent.device_id == d.id)
                .order_by(ChangeEvent.ts.desc())
                .limit(50)
            )
        ],
        "open_alerts": db.query(Alert)
        .filter(Alert.device_id == d.id, Alert.is_ack.is_(False))
        .count(),
    }


@router.post(
    "/devices/{device_id}/approve", tags=["Устройства"], summary="Одобрить устройство"
)
def approve_device(
    device_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(operator),
):
    d = db.get(Device, device_id)
    if d is None:
        raise HTTPException(404, "Не найдено")
    d.is_known = True
    _ack_unknown_alerts(db, [d.id], user)
    audit(db, user, "approve", "device", d.id, {"name": d.name}, request)
    db.commit()
    return {"ok": True}


@router.post(
    "/devices/approve-all",
    tags=["Устройства"],
    summary="Одобрить все неизвестные устройства",
)
def approve_all(
    request: Request, db: Session = Depends(get_db), user: User = Depends(operator)
):
    devs = db.scalars(select(Device).where(Device.is_known.is_(False))).all()
    for d in devs:
        d.is_known = True
    _ack_unknown_alerts(db, [d.id for d in devs], user)
    audit(db, user, "approve_all", "device", "", {"count": len(devs)}, request)
    db.commit()
    return {"approved": len(devs)}


def _ack_unknown_alerts(db: Session, device_ids: list[int], user: User) -> None:
    from ..models import utcnow

    if not device_ids:
        return
    for a in db.scalars(
        select(Alert).where(
            Alert.device_id.in_(device_ids),
            Alert.kind == "unknown_device",
            Alert.is_ack.is_(False),
        )
    ):
        a.is_ack, a.ack_by, a.ack_at = True, user.username, utcnow()


def _iface_out(i: Interface) -> InterfaceOut:
    out = InterfaceOut.model_validate(i)
    out.tagged_vlan_ids = [v.id for v in i.tagged_vlans]
    return out


def _iface_apply(db: Session, obj: Interface, data: dict) -> None:
    tagged = data.pop("tagged_vlan_ids", None)
    for k, v in data.items():
        setattr(obj, k, v)
    if tagged is not None:
        obj.tagged_vlans = (
            list(db.scalars(select(VLAN).where(VLAN.id.in_(tagged)))) if tagged else []
        )


router.include_router(
    crud_router(
        prefix="/interfaces",
        model=Interface,
        in_schema=InterfaceIn,
        update_schema=InterfaceUpdate,
        out_schema=InterfaceOut,
        object_type="interface",
        tags=["Интерфейсы"],
        order_by=Interface.name,
        filters={"device_id": (Interface.device_id, int)},
        apply=_iface_apply,
        serialize=lambda db, o: _iface_out(o),
        search_columns=[Interface.name, Interface.description, Interface.mac],
    )
)


def _vlan_out(db: Session, v: VLAN) -> dict:
    out = VLANOut.model_validate(v).model_dump()
    out["interfaces"] = (
        db.query(Interface).filter(Interface.untagged_vlan_id == v.id).count()
    )
    return out


router.include_router(
    crud_router(
        prefix="/vlans",
        model=VLAN,
        in_schema=VLANIn,
        update_schema=VLANUpdate,
        out_schema=VLANOut,
        object_type="vlan",
        tags=["VLAN"],
        order_by=VLAN.vid,
        filters={"site_id": (VLAN.site_id, int), "vid": (VLAN.vid, int)},
        serialize=_vlan_out,
        search_columns=[VLAN.name, VLAN.description],
    )
)


def _prefix_out(db: Session, p: Prefix) -> PrefixOut:
    out = PrefixOut.model_validate(p)
    net = ipaddress.ip_network(p.prefix, strict=False)
    out.size = net.num_addresses - (2 if net.version == 4 and net.prefixlen < 31 else 0)
    ips = db.scalars(select(IPAddress.ip)).all()
    out.used = sum(1 for ip in ips if ipaddress.ip_address(ip) in net)
    return out


router.include_router(
    crud_router(
        prefix="/prefixes",
        model=Prefix,
        in_schema=PrefixIn,
        update_schema=PrefixUpdate,
        out_schema=PrefixOut,
        object_type="prefix",
        tags=["IP-адреса"],
        order_by=Prefix.prefix,
        filters={"site_id": (Prefix.site_id, int), "vlan_id": (Prefix.vlan_id, int)},
        serialize=_prefix_out,
        search_columns=[Prefix.prefix, Prefix.description],
    )
)

router.include_router(
    crud_router(
        prefix="/ip-addresses",
        model=IPAddress,
        in_schema=IPIn,
        update_schema=IPUpdate,
        out_schema=IPOut,
        object_type="ip",
        tags=["IP-адреса"],
        order_by=IPAddress.ip,
        filters={
            "device_id": (IPAddress.device_id, int),
            "interface_id": (IPAddress.interface_id, int),
            "source": (IPAddress.source, str),
        },
        search_columns=[
            IPAddress.ip,
            IPAddress.dns_name,
            IPAddress.mac,
            IPAddress.description,
        ],
    )
)


@router.get(
    "/prefixes/{prefix_id}/addresses",
    tags=["IP-адреса"],
    summary="Адреса внутри подсети",
)
def prefix_addresses(
    prefix_id: int, db: Session = Depends(get_db), _: User = Depends(viewer)
):
    p = db.get(Prefix, prefix_id)
    if p is None:
        raise HTTPException(404, "Не найдено")
    net = ipaddress.ip_network(p.prefix, strict=False)
    rows = [
        x for x in db.scalars(select(IPAddress)) if ipaddress.ip_address(x.ip) in net
    ]
    rows.sort(key=lambda x: ipaddress.ip_address(x.ip))
    names = {d.id: d.name for d in db.scalars(select(Device))}
    out = []
    for r in rows:
        o = IPOut.model_validate(r).model_dump()
        o["device_name"] = names.get(r.device_id, "")
        out.append(o)
    return out


def _link_apply(db: Session, obj: Link, data: dict) -> None:
    a, b = data.get("a_interface_id"), data.get("b_interface_id")
    if a is not None and b is not None:
        if a == b:
            raise HTTPException(422, "Интерфейсы связи должны различаться")
        for iid in (a, b):
            if db.get(Interface, iid) is None:
                raise HTTPException(422, f"Интерфейс {iid} не существует")
        data["a_interface_id"], data["b_interface_id"] = min(a, b), max(a, b)
        obj.kind = "manual"
    for k, v in data.items():
        setattr(obj, k, v)


def _link_out(db: Session, l: Link) -> dict:
    out = LinkOut.model_validate(l).model_dump()
    out.update(
        a_device_id=l.a_interface.device_id,
        a_device=l.a_interface.device.name,
        a_interface=l.a_interface.name,
        b_device_id=l.b_interface.device_id,
        b_device=l.b_interface.device.name,
        b_interface=l.b_interface.name,
    )
    return out


router.include_router(
    crud_router(
        prefix="/links",
        model=Link,
        in_schema=LinkIn,
        update_schema=LinkUpdate,
        out_schema=LinkOut,
        object_type="link",
        tags=["Связи"],
        order_by=Link.id,
        filters={"kind": (Link.kind, str)},
        apply=_link_apply,
        serialize=_link_out,
        search_columns=[Link.description, Link.kind],
    )
)
