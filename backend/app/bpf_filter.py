"""Small, bounded packet display filter. Each expression is parsed once per query."""

from __future__ import annotations

import json
import operator
import re
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address

MAX_DEPTH = 16
MAX_LENGTH = 512
PROTOCOLS = {"tcp", "udp", "dns", "http", "tls", "arp", "icmp"}
FIELDS = {
    "ip.src",
    "ip.dst",
    "ip.addr",
    "port",
    "tcp.port",
    "udp.port",
    "len",
    "contains",
}
OPS = {
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    ">": operator.gt,
    "<=": operator.le,
    ">=": operator.ge,
}
TOKEN = re.compile(
    r"""[()]|==|!=|<=|>=|[<>]|[0-9A-Za-z_.:-]+|"(?:[^"\\]|\\["\\])*"|'(?:[^'\\]|\\['\\])*'"""
)


class FilterError(ValueError):
    def __init__(self, message: str, position: int):
        self.position = position
        self.message = message
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class Token:
    text: str
    start: int


@dataclass(frozen=True, slots=True)
class Node:
    kind: str
    children: tuple[Node, ...] = ()
    op: str = ""
    value: str | int = ""


def tokenize(query: str) -> list[Token]:
    if not isinstance(query, str):
        raise FilterError("필터는 문자열로 입력하세요.", 0)
    if len(query) > MAX_LENGTH:
        raise FilterError("필터는 512자까지 입력할 수 있습니다.", MAX_LENGTH)
    for index, ch in enumerate(query):
        if not ch.isprintable() and ch not in " \t\r\n":
            raise FilterError("제어 문자나 비가시 문자는 사용할 수 없습니다.", index)
    tokens = []
    i = 0
    while i < len(query):
        if query[i].isspace():
            i += 1
            continue
        match = TOKEN.match(query, i)
        if not match:
            raise FilterError("기호 또는 따옴표를 확인하세요.", i)
        tokens.append(Token(match[0], i))
        i = match.end()
    return [*tokens, Token("", len(query))]


class Parser:
    def __init__(self, query: str):
        self.tokens = tokenize(query)
        self.i = 0

    @property
    def current(self):
        return self.tokens[self.i]

    def accept(self, keyword):
        if self.current.text.lower() == keyword:
            self.i += 1
            return True
        return False

    def parse(self):
        if not self.current.text:
            return Node("all")
        expr = self.or_expr(0)
        if self.current.text:
            raise FilterError("and, or 또는 식의 끝이 필요합니다.", self.current.start)
        return expr

    def or_expr(self, depth):
        operands = [self.and_expr(depth)]
        while self.accept("or"):
            operands.append(self.and_expr(depth))
        return operands[0] if len(operands) == 1 else Node("or", tuple(operands))

    def and_expr(self, depth):
        operands = [self.not_expr(depth)]
        while self.accept("and"):
            operands.append(self.not_expr(depth))
        return operands[0] if len(operands) == 1 else Node("and", tuple(operands))

    def not_expr(self, depth):
        if depth > MAX_DEPTH:
            raise FilterError(
                "괄호와 not은 16단계까지 중첩할 수 있습니다.", self.current.start
            )
        if self.accept("not"):
            return Node("not", (self.not_expr(depth + 1),))
        if self.accept("("):
            child = self.or_expr(depth + 1)
            if not self.accept(")"):
                raise FilterError("닫는 괄호가 필요합니다.", self.current.start)
            return child
        return self.predicate()

    def predicate(self):
        field = self.current.text.lower()
        if field not in PROTOCOLS | FIELDS:
            raise FilterError(
                "프로토콜 또는 비교할 필드를 입력하세요.", self.current.start
            )
        self.i += 1
        if field in PROTOCOLS:
            return Node(field)
        op = self.current.text
        if op not in OPS or (field == "contains" and op not in {"==", "!="}):
            raise FilterError("비교 연산자를 확인하세요.", self.current.start)
        self.i += 1
        token = self.current
        raw = token.text
        if not raw or raw in OPS or raw in {"(", ")"}:
            raise FilterError("비교할 값을 입력하세요.", token.start)
        if raw[0] in "\"'":
            raw = re.sub(r"\\(.)", r"\1", raw[1:-1])
        value: int | str
        if field.startswith("ip."):
            try:
                value = int(IPv4Address(raw))
            except ValueError as exc:
                raise FilterError(
                    "올바른 IPv4 주소를 입력하세요.", token.start
                ) from exc
        elif field == "contains":
            if not raw:
                raise FilterError("검색할 내용을 입력하세요.", token.start)
            value = raw.casefold()
        else:
            limit = 4294967295 if field == "len" else 65535
            if not raw.isascii() or not raw.isdigit() or int(raw) > limit:
                raise FilterError(
                    f"0에서 {limit} 사이의 정수를 입력하세요.", token.start
                )
            value = int(raw)
        self.i += 1
        return Node(field, op=op, value=value)


def parse_filter(query: str) -> Node:
    return Parser(query).parse()


def _transport(row: dict, protocol: str) -> str:
    value = row.get("transport")
    if not value:
        meta = row.get("app_meta")
        if not meta and row.get("app_meta_json"):
            try:
                meta = json.loads(row["app_meta_json"])
            except (ValueError, TypeError, RecursionError):
                meta = None
        if isinstance(meta, dict):
            value = meta.get("transport")
    return (
        str(value).lower()
        if value
        else {"tls": "tcp", "http": "tcp", "dns": "udp"}.get(protocol, protocol)
    )


def evaluate(node: Node, row: dict) -> bool:
    kind = node.kind
    if kind == "all":
        return True
    if kind == "or":
        return any(evaluate(c, row) for c in node.children)
    if kind == "and":
        return all(evaluate(c, row) for c in node.children)
    if kind == "not":
        return not evaluate(node.children[0], row)
    protocol = str(row.get("protocol", "")).lower()
    if kind in PROTOCOLS:
        return protocol == kind or (
            kind in {"tcp", "udp"} and _transport(row, protocol) == kind
        )
    if kind == "contains":
        summary = str(row.get("info_summary", "")).casefold()
        present = node.value in summary
        if not present:
            try:
                payload = bytes.fromhex(row.get("raw_hex") or "")
            except (ValueError, TypeError):
                payload = b""
            present = node.value in payload.decode("utf-8", "replace").casefold()
        return present if node.op == "==" else not present
    if kind.startswith("ip."):
        keys = {
            "ip.addr": ("src_ip", "dst_ip"),
            "ip.src": ("src_ip",),
            "ip.dst": ("dst_ip",),
        }
        values = []
        for key in keys[kind]:
            if row.get(key):
                try:
                    values.append(int(IPv4Address(row[key])))
                except ValueError:
                    continue
    else:
        if kind in ("tcp.port", "udp.port") and _transport(row, protocol) != kind[:3]:
            return False
        names = ("length",) if kind == "len" else ("src_port", "dst_port")
        values = [row[k] for k in names if isinstance(row.get(k), int)]
    # Either endpoint can match. For !=, neither endpoint may match.
    compare = OPS[node.op]
    combine = all if node.op == "!=" else any
    return bool(values) and combine(compare(item, node.value) for item in values)


def compile_filter(text: str) -> Callable[[dict], bool]:
    tree = parse_filter(text)
    return lambda row: evaluate(tree, row)
