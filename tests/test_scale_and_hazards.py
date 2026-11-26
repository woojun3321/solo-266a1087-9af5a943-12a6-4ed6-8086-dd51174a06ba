"""规模性能、批内单 /32 隐患、证据可重放等专项测试。"""
from __future__ import annotations

import time

from app.ipcore import parse_prefix, simulate
from app.models import PlanRequest, Requirement, RouteTable
from app.planner import solve


def _ip(net: int) -> str:
    return ".".join(str((net >> (8 * i)) & 0xFF) for i in (3, 2, 1, 0))


def _raw_lpm(raw_routes: dict[str, str], addr: int) -> tuple[str | None, str | None]:
    """独立实现：完全按原始路由表字符串做最长前缀匹配，用于重放证据。"""
    best_prefix = None
    best_len = -1
    best_nh = None
    for text, nh in raw_routes.items():
        net, length = parse_prefix(text)
        if length == 0 or (addr >> (32 - length)) == (net >> (32 - length)):
            if length > best_len:
                best_prefix, best_len, best_nh = text, length, nh
    return best_prefix, best_nh


def _addr(text: str) -> int:
    value = 0
    for octet in text.split("."):
        value = (value << 8) | int(octet)
    return value


# ---------- 批内 /32 隐患：全旧、全新都可达，中途只有一条 /32 走错出口 ----------

def test_mid_switch_single_slash32_wrong_exit_detected():
    # A 入口、两条 /32 保通要求。
    # 全旧：A 对 .1 走 ISP1，B 对 .2 走 ISP1 —— 都满足；
    # 全新：A 对 .1 交 B 且 B 新表走 ISP1；B 对 .2 交 A 且 A 新表走 ISP1 —— 都满足。
    # 但只先换 A 时，.1 到 B，而 B 仍是旧表把 .1 送 WRONG —— 恰好只有一条 /32 出错。
    old = {
        "A": RouteTable(routes={"10.0.0.1/32": "ISP1", "10.0.0.2/32": "WRONG"}),
        "B": RouteTable(routes={"10.0.0.1/32": "WRONG", "10.0.0.2/32": "ISP1"}),
    }
    new = {
        "A": RouteTable(routes={"10.0.0.1/32": "B", "10.0.0.2/32": "ISP1"}),
        "B": RouteTable(routes={"10.0.0.1/32": "ISP1", "10.0.0.2/32": "A"}),
    }
    req = PlanRequest(
        old_tables=old,
        new_tables=new,
        topology={"A": ["B"], "B": ["A"]},
        requirements=[
            Requirement(entry_router="A", dst_prefix="10.0.0.1/32", exit_node="ISP1"),
            Requirement(entry_router="B", dst_prefix="10.0.0.2/32", exit_node="ISP1"),
        ],
    )
    for mask_devices in ([], ["A", "B"]):
        state = set(mask_devices)
        effective = {
            d: (new[d].routes if d in state else old[d].routes) for d in ("A", "B")
        }
        for entry, dst in (("A", "10.0.0.1"), ("B", "10.0.0.2")):
            parsed = {d: {parse_prefix(p): nh for p, nh in rt.items()} for d, rt in effective.items()}
            from app.ipcore import RouteTableView

            ok, _, _ = simulate(RouteTableView(parsed, {"A": ["B"], "B": ["A"]}), entry, _addr(dst), "ISP1")
            assert ok, f"端点状态 {sorted(state)} 下 {entry}->{dst} 应可达 ISP1"

    res = solve(req)
    assert res["status"] == "unsat"
    w = res["witness"]
    # 证据必须是那条中途单 /32，不能是端点状态
    assert w["switched_devices"] == ["A"]
    assert w["dst_equivalence_class"] == "10.0.0.1/32"
    assert w["reason"] == "wrong_exit"


# ---------- 证据逐跳记录可从原始路由表重放 ----------

def test_witness_hops_replay_against_raw_tables():
    old = {
        "A": RouteTable(routes={"10.1.0.0/16": "B", "0.0.0.0/0": "B"}),
        "B": RouteTable(routes={"10.1.0.0/16": "ISP1", "0.0.0.0/0": "ISP1"}),
        "C": RouteTable(routes={"0.0.0.0/0": "ISP1"}),
    }
    new = {
        "A": RouteTable(routes={"10.1.0.0/16": "C", "0.0.0.0/0": "C"}),
        "B": RouteTable(routes={"10.1.0.0/16": "ISP1", "0.0.0.0/0": "ISP1"}),
        "C": RouteTable(routes={"10.1.0.0/16": "ISP2", "0.0.0.0/0": "ISP1"}),
    }
    req = PlanRequest(
        old_tables=old,
        new_tables=new,
        requirements=[
            Requirement(entry_router="A", dst_prefix="10.1.0.0/16", exit_node="ISP1"),
        ],
    )
    res = solve(req)
    assert res["status"] == "unsat"
    w = res["witness"]

    switched = set(w["switched_devices"])
    raw = {d: (new[d].routes if d in switched else old[d].routes) for d in old}

    addr = _addr(w["dst_address"])
    cur = w["entry_router"]
    hops = w["hop_by_hop"]
    replayed = []
    for hop in hops:
        if hop["next_hop"] is None and hop["matched_prefix"] is None:
            # 环路闭合标记：节点已出现过
            assert hop["node"] in [n for _, n in replayed]
            continue
        prefix, nh = _raw_lpm(raw[hop["node"]], addr)
        assert hop["matched_prefix"] == prefix, (
            f"{hop['node']} 命中前缀 {hop['matched_prefix']} 与原始表 LPM {prefix} 不一致"
        )
        assert hop["next_hop"] == nh
        replayed.append((hop["matched_prefix"], hop["node"]))
        cur = nh
    assert w["reason"] in {"no_route", "wrong_exit", "loop", "no_link"}


# ---------- 规模与性能 ----------

def _detail_tables(devices: list[str], total_routes: int, dst_parts: int):
    """构造一台设备 1000+ 条 /32 明细，且新表把这些 /32 改指下一台设备的有序依赖。"""
    addrs = list(range(10 * 2**24, 10 * 2**24 + dst_parts))
    old, new = {}, {}
    for i, d in enumerate(devices):
        ro = {"10.0.0.0/16": "ISP1", "0.0.0.0/0": "ISP1"}
        rn = dict(ro)
        for a in addrs:
            ro[f"{_ip(a)}/32"] = "ISP1"
            nh = devices[i + 1] if i + 1 < len(devices) else "ISP1"
            rn[f"{_ip(a)}/32"] = nh
        for k in range(total_routes - len(ro)):
            a = 11 * 2**24 + k * 256
            ro[f"{_ip(a)}/24"] = "ISP1"
            rn[f"{_ip(a)}/24"] = "ISP1"
        old[d] = RouteTable(routes=ro)
        new[d] = RouteTable(routes=rn)
    return old, new


def test_scale_twelve_devices_1100_routes_per_side_within_10s():
    devices = [f"R{i}" for i in range(12)]
    old, new = _detail_tables(devices, 1100, 1000)
    assert all(len(t.routes) <= 1100 for t in old.values())
    assert all(len(t.routes) <= 1100 for t in new.values())
    req = PlanRequest(
        old_tables=old,
        new_tables=new,
        topology={
            d: [devices[(i + 1) % 12], devices[(i - 1) % 12]]
            for i, d in enumerate(devices)
        },
        requirements=[
            Requirement(entry_router="R0", dst_prefix="10.0.0.0/16", exit_node="ISP1")
        ],
    )
    t0 = time.monotonic()
    res = solve(req)
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0, f"单次请求耗时 {elapsed:.2f}s 超限"
    assert res["status"] == "ok"
    assert res["equivalence_class_count"] > 1000  # 明细分出了大量等价类
    assert res["states_checked"] <= 4096


def test_scale_single_requirement_exhaustive_mid_states_within_10s():
    """单条保通要求、每台设备 1100 条路由，且每个中途状态都要被校验。"""
    devices = [f"R{i}" for i in range(12)]
    old, new = _detail_tables(devices, 1100, 1100)
    req = PlanRequest(
        old_tables=old,
        new_tables=new,
        requirements=[
            Requirement(entry_router="R0", dst_prefix="10.0.0.0/16", exit_node="ISP1")
        ],
    )
    t0 = time.monotonic()
    res = solve(req)
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0, f"单次请求耗时 {elapsed:.2f}s 超限"
    assert res["status"] in {"ok", "unsat"}
