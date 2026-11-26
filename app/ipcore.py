"""IPv4 前缀工具、最长前缀匹配、前缀等价类分解与逐跳仿真。

校验不能逐地址穷举：本模块把每条保通要求的目的网段，按所有路由表中出现过的
前缀边界切分成有限个“路由等价类”（canonical 前缀）。同一等价类内任意地址的
最长前缀匹配结果在每台设备上都相同，因此每个等价类只抽一个代表地址验证即可。

性能要点：最长前缀匹配用「长度索引 + 前缀字典」实现（只探表中实际出现的
前缀长度），等价类分解用前缀边界 trie 实现（只沿真实边界路径下钻），避免在
大表上做逐条扫描或反复构造前缀列表。
"""
from __future__ import annotations

from dataclasses import dataclass, field

Prefix = tuple[int, int]  # (network_addr_int, prefix_length)

# _MASKS[length] = 保留高 length 位的掩码（length=0 时为 0）
_MASKS = [((1 << length) - 1) << (32 - length) if length else 0 for length in range(33)]


class PrefixError(ValueError):
    pass


def parse_prefix(text: str) -> Prefix:
    if not isinstance(text, str) or "/" not in text:
        raise PrefixError(f"非法网段: {text!r}，应为 a.b.c.d/len 形式")
    addr_part, _, len_part = text.partition("/")
    octets = addr_part.split(".")
    if len(octets) != 4:
        raise PrefixError(f"非法 IPv4 地址: {addr_part!r}")
    try:
        addr = 0
        for o in octets:
            v = int(o)
            if not 0 <= v <= 255:
                raise ValueError
            addr = (addr << 8) | v
        length = int(len_part)
        if not 0 <= length <= 32:
            raise ValueError
    except ValueError:
        raise PrefixError(f"非法网段: {text!r}")
    net = addr & _MASKS[length]
    if net != addr:
        raise PrefixError(f"网段 {text!r} 主机位非零，是否应为 {ip_str(net)}/{length}?")
    return net, length


def ip_str(addr: int) -> str:
    return ".".join(str((addr >> (8 * i)) & 0xFF) for i in (3, 2, 1, 0))


def prefix_str(p: Prefix) -> str:
    return f"{ip_str(p[0])}/{p[1]}"


class TableIndex:
    """单张路由表的 LPM 索引：按前缀长度分桶，只查表中实际存在的长度。

    每条路由是独立的前缀条目；同长度不可能有两个都匹配的前缀，因为匹配同长度
    前缀必然完全相同。因此按长度从长到短第一次命中就是 LPM 结果。桶数量不超过
    表中出现的不同前缀长度（≤ 33），而不是固定的 33 次探针。
    """

    __slots__ = ("buckets",)

    def __init__(self, table: dict[Prefix, str]):
        buckets: dict[int, dict[int, str]] = {}
        for (net, length), nh in table.items():
            by_net = buckets.get(length)
            if by_net is None:
                by_net = buckets[length] = {}
            by_net[net] = nh
        self.buckets = sorted(buckets.items(), reverse=True)

    def lpm(self, addr: int) -> tuple[Prefix | None, str | None]:
        for length, by_net in self.buckets:
            net = addr & _MASKS[length]
            nh = by_net.get(net)
            if nh is not None:
                return (net, length), nh
        return None, None


def lpm_in_table(table: dict[Prefix, str], addr: int) -> tuple[Prefix | None, str | None]:
    """在单个路由表中做最长前缀匹配（一次性入口，内部构临时索引）。"""
    return TableIndex(table).lpm(addr) if table else (None, None)


# ---------------------------------------------------------------------------
# 等价类分解
# ---------------------------------------------------------------------------

class _BoundaryNode:
    """边界前缀 trie 节点。

    child[bit] 指向下一位；is_prefix 标记本节点恰好是一个边界前缀；
    subcount 记录“包含本节点前缀的边界前缀条数”（含本节点自身），
    因此 subcount - is_prefix 就是本节点内严格更深的边界数量。
    """

    __slots__ = ("child", "is_prefix", "subcount")

    def __init__(self) -> None:
        self.child: list[_BoundaryNode | None] = [None, None]
        self.is_prefix = False
        self.subcount = 0


def build_boundary_trie(boundary: set[Prefix] | list[Prefix]) -> _BoundaryNode:
    root = _BoundaryNode()
    for net, length in boundary:
        node = root
        node.subcount += 1
        for depth in range(length):
            bit = (net >> (31 - depth)) & 1
            nxt = node.child[bit]
            if nxt is None:
                nxt = _BoundaryNode()
                node.child[bit] = nxt
            node = nxt
            node.subcount += 1
        node.is_prefix = True
    return root


def decompose_with_trie(prefix: Prefix, root: _BoundaryNode) -> list[Prefix]:
    """用已构建的边界 trie 把 prefix 切成路由等价类。"""
    net, length = prefix
    node: _BoundaryNode | None = root
    for depth in range(length):
        node = node.child[(net >> (31 - depth)) & 1]
        if node is None:
            # 该网段路径上没有任何边界前缀，整段等价
            return [prefix]

    own = 1 if node.is_prefix else 0
    if node.subcount == own or length == 32:
        # 只有更长（严格更深）的边界才需要继续切分
        return [prefix]

    out: list[Prefix] = []

    def rec(p: Prefix, q: _BoundaryNode | None) -> None:
        if q is None or p[1] == 32 or q.subcount == (1 if q.is_prefix else 0):
            out.append(p)
            return
        depth = p[1]
        bit = 1 << (31 - depth)
        rec((p[0], depth + 1), q.child[0])
        rec((p[0] | bit, depth + 1), q.child[1])

    rec(prefix, node)
    return out


def decompose(prefix: Prefix, boundary: set[Prefix]) -> list[Prefix]:
    """把 prefix 按 boundary 中的前缀边界切成路由等价类。

    切分结果两两不相交、并集恰为 prefix；每个结果前缀要么自身是边界前缀且
    内部没有更长的边界，要么内部不含任何 boundary 前缀——后者内部 LPM 结果
    恒定，整段等价。
    """
    return decompose_with_trie(prefix, build_boundary_trie(boundary))


# ---------------------------------------------------------------------------
# 路由视图与逐跳仿真
# ---------------------------------------------------------------------------

class RouteTableView:
    """某一换表状态下全网的路由视图。"""

    def __init__(
        self,
        effective: dict[str, dict[Prefix, str]],
        topology: dict[str, list[str]] | None,
    ):
        self.effective = effective
        self.topology = topology
        self.nodes = set(effective)
        self._indexes = {node: TableIndex(table) for node, table in effective.items()}

    def lpm(self, node: str, addr: int) -> tuple[Prefix | None, str | None]:
        index = self._indexes.get(node)
        if index is None:
            return None, None
        return index.lpm(addr)


@dataclass
class Hop:
    node: str
    matched_prefix: str | None
    next_hop: str | None
    note: str | None = None


@dataclass
class Witness:
    """无解证据：在某个换表状态下，对某个目的地址的逐跳路径与失效原因。"""

    switched: list[str]
    requirement_index: int
    dst_address: str
    dst_ec_prefix: str
    entry_router: str
    expected_exit: str
    reason: str  # loop | no_route | wrong_exit | no_link | first_hop_mismatch
    hops: list[Hop] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "switched_devices": self.switched,
            "requirement_index": self.requirement_index,
            "dst_address": self.dst_address,
            "dst_equivalence_class": self.dst_ec_prefix,
            "entry_router": self.entry_router,
            "expected_exit": self.expected_exit,
            "reason": self.reason,
            "hop_by_hop": [
                {
                    "node": h.node,
                    "matched_prefix": h.matched_prefix,
                    "next_hop": h.next_hop,
                    **({"note": h.note} if h.note else {}),
                }
                for h in self.hops
            ],
        }


def simulate(
    view: RouteTableView,
    entry: str,
    addr: int,
    expected_exit: str,
    max_hops: int = 64,
) -> tuple[bool, str | None, list[Hop]]:
    """从 entry 逐跳转发 addr，返回 (是否到达 expected_exit, 失效原因, 逐跳记录)。"""
    hops: list[Hop] = []
    if entry == expected_exit:
        return True, None, hops
    cur = entry
    seen: set[str] = set()
    for _ in range(max_hops):
        if cur in seen:
            # 环路闭合：重复节点已在 hops 中，仅补一条闭合标记
            hops.append(Hop(cur, None, None, note=f"回到已访问节点 {cur}，形成环路"))
            return False, "loop", hops
        seen.add(cur)
        matched, nh = view.lpm(cur, addr)
        if nh is None:
            hops.append(Hop(cur, prefix_str(matched) if matched else None, None))
            return False, "no_route", hops
        hops.append(Hop(cur, prefix_str(matched) if matched else None, nh))
        if nh == expected_exit:
            return True, None, hops
        if nh not in view.nodes:
            # 非路由器名称 => 直连出口/接口名，与期望出口不符即断路到错误出口
            return False, "wrong_exit", hops
        if view.topology is not None and nh not in set(view.topology.get(cur, [])):
            return False, "no_link", hops
        cur = nh
    return False, "loop", hops
