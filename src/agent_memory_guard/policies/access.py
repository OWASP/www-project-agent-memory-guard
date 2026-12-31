"""Per-agent access control: who may read and write which keys.

An :class:`AccessPolicy` is a list of :class:`AccessRule` objects plus a few
settings. The guard checks it as a hard gate *before* any detector runs, before
the existence check on read, and before the store is touched. A denial raises
:class:`~agent_memory_guard.exceptions.AccessDenied`, which is a
``PolicyViolation``, so code that already catches ``PolicyViolation`` keeps
working.

Example:
    >>> from agent_memory_guard import AccessRule, MemoryGuard, Policy
    >>> policy = Policy.strict().with_access(
    ...     AccessRule("plan", keys=["plan.*"], writers=["supervisor"], readers=["*"]),
    ...     default="allow",
    ...     admins=["supervisor"],
    ... )
    >>> guard = MemoryGuard(policy=policy)
    >>> guard.as_agent("supervisor").write("plan.step1", "collect Q3 numbers")
    <Action.ALLOW: 'allow'>

The decision runs in a fixed order, and every stage must pass:

1. **registry**: with a ``principals`` registry declared, an undeclared id is denied;
2. **admin**: ``rollback``, ``retire`` and ``snapshot`` need one of ``admins``;
3. **rule**: the first rule whose ``keys`` match decides, using ``writers`` for
   write, delete and promote and ``readers`` for read;
4. **default**: keys no rule covers get ``default`` (``"allow"`` or ``"deny"``);
5. **class**: writing, deleting or promoting into or out of a gated class (POLICY
   and VERIFIED_PREFERENCE by default) needs ``class_writers``.

The class gate runs after the key rules, so an agent that may not touch a key
learns nothing about its label. When ``admins`` is empty, nobody may run admin
operations or change POLICY and VERIFIED_PREFERENCE memory. To let code that
uses the guard without an agent identity do so, as in 0.3, name
``"<anonymous>"`` among the admins; then any code that loses its agent identity
(for example a thread started without ``copy_context()``) gets those rights too.
"""
from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, NoReturn, cast

from agent_memory_guard.classification import MemoryClass
from agent_memory_guard.identity import check_id, is_valid_id
from agent_memory_guard.trace import TraceStep

OWNER = "{owner}"
ANONYMOUS = "<anonymous>"
_GLOB_CHARS = re.compile(r"[*?\[]")

READ_OPS = frozenset({"read"})
WRITE_OPS = frozenset({"write", "delete", "promote"})
ADMIN_OPS = frozenset({"rollback", "retire", "snapshot"})
OPERATIONS = READ_OPS | WRITE_OPS | ADMIN_OPS
_GATED_BY_DEFAULT = (MemoryClass.POLICY, MemoryClass.VERIFIED_PREFERENCE)
_NO_ROLES: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Selector:
    """Who a writers/readers/admins entry matches.

    ``"*"`` matches anyone, including anonymous callers; ``"<id>"`` one agent;
    ``"role:<name>"`` every agent the registry gives that role; ``"{owner}"`` the
    agent named by the key's ``{owner}`` segment; ``"<anonymous>"`` callers with
    no agent identity.
    """

    raw: str
    kind: str  # "any" | "id" | "role" | "owner" | "anonymous"
    value: str | None = None

    @classmethod
    def parse(cls, raw: Any) -> Selector:
        if not isinstance(raw, str):
            raise TypeError(f"Selector must be a str, not {type(raw).__name__}: {raw!r}")
        text = raw.strip()
        if text == "*":
            return cls(text, "any")
        if text == OWNER:
            return cls(text, "owner")
        if text == ANONYMOUS:
            return cls(text, "anonymous")
        if text.startswith("role:"):
            role = text[5:]
            if not is_valid_id(role):
                raise ValueError(f"Bad role name in selector {raw!r}")
            return cls(text, "role", role)
        if not is_valid_id(text):
            raise ValueError(
                f"Bad selector {raw!r}: expected '*', an agent id, 'role:<name>', "
                f"'{OWNER}' or '{ANONYMOUS}'"
            )
        return cls(text, "id", text)

    def matches(self, pid: str | None, roles: frozenset[str], owner: str | None) -> bool:
        if self.kind == "any":
            return True
        if self.kind == "anonymous":
            return pid is None
        if pid is None:  # an anonymous caller matches only "*" and "<anonymous>"
            return False
        if self.kind == "id":
            return pid == self.value
        if self.kind == "role":
            return self.value in roles
        return owner is not None and pid == owner


def _selectors(raw: Iterable[str] | str, where: str) -> tuple[Selector, ...]:
    if isinstance(raw, str):
        raw = (raw,)
    try:
        return tuple(Selector.parse(r) for r in raw)
    except (TypeError, ValueError) as exc:
        raise type(exc)(f"{where}: {exc}") from None


def _strip_fnmatch(pattern: str) -> str:
    """Return the body of ``fnmatch.translate(pattern)`` without its wrapper.

    The wrapper is ``(?s:...)\\Z`` up to Python 3.13 and ``(?s:...)\\z`` from 3.14.
    """
    translated = fnmatch.translate(pattern)
    m = re.fullmatch(r"\(\?s:(.*)\)\\[Zz]", translated, re.DOTALL)
    if m is None:  # pragma: no cover - a future fnmatch change
        raise RuntimeError(f"Unexpected fnmatch.translate output: {translated!r}")
    return m.group(1)


def _compile_key(pattern: str, rule: str) -> tuple[str, re.Pattern[str], bool]:
    """Compile one key glob. Returns (literal prefix, regex, binds_owner).

    Globs mean the same as ``PolicyRule.keys`` (``*`` also crosses dots).
    ``{owner}`` stands for exactly one key segment: whatever is between two dots.
    """
    count = pattern.count(OWNER)
    if count == 0:
        prefix = _GLOB_CHARS.split(pattern, maxsplit=1)[0]
        return prefix, re.compile(r"(?s:" + _strip_fnmatch(pattern) + r")\Z"), False
    if count > 1:
        raise ValueError(f"Access rule {rule!r}: key {pattern!r} has more than one {OWNER}")
    left, right = pattern.split(OWNER)
    if not left:
        raise ValueError(
            f"Access rule {rule!r}: key {pattern!r} starts with {OWNER}; put a literal "
            f"prefix before it, e.g. 'agents.{OWNER}.*'"
        )
    if _GLOB_CHARS.search(left) or "{" in left or "}" in left:
        raise ValueError(
            f"Access rule {rule!r}: key {pattern!r} has a wildcard before {OWNER}; "
            f"everything before {OWNER} must be literal, e.g. 'agents.{OWNER}.*'"
        )
    if not left.endswith(".") or (right and not right.startswith(".")):
        raise ValueError(
            f"Access rule {rule!r}: {OWNER} in {pattern!r} must be a whole key segment, "
            f"e.g. 'agents.{OWNER}.*'"
        )
    body = re.escape(left) + r"(?P<owner>[^.]+)" + (_strip_fnmatch(right) if right else "")
    return left, re.compile(r"(?s:" + body + r")\Z"), True


@dataclass(frozen=True)
class AccessRule:
    """Who may write (and delete and promote) and who may read keys matching ``keys``.

    Args:
        name: Rule name, shown in events, errors and traces.
        keys: Key globs. ``{owner}`` binds one key segment to the agent that owns it.
        writers: Selectors allowed to write, delete and promote. Required; ``()``
            means nobody.
        readers: Selectors allowed to read. Required; ``()`` means nobody.

    Rules are first-match: the first rule whose ``keys`` match a key decides.
    """

    name: str
    keys: Sequence[str]
    writers: Sequence[str]
    readers: Sequence[str]
    # Compiled in __post_init__.
    _compiled: tuple[tuple[str, re.Pattern[str], bool, str], ...] = field(
        init=False, repr=False, compare=False
    )
    _writers: tuple[Selector, ...] = field(init=False, repr=False, compare=False)
    _readers: tuple[Selector, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("Access rule needs a non-empty name")
        for attr in ("keys", "writers", "readers"):
            value = getattr(self, attr)
            object.__setattr__(self, attr, (value,) if isinstance(value, str) else tuple(value))
        if not self.keys:
            raise ValueError(f"Access rule {self.name!r} needs at least one key pattern")
        compiled = tuple((*_compile_key(k, self.name), k) for k in self.keys)
        object.__setattr__(self, "_compiled", compiled)
        object.__setattr__(self, "_writers", _selectors(self.writers, f"rule {self.name!r} writers"))
        object.__setattr__(self, "_readers", _selectors(self.readers, f"rule {self.name!r} readers"))
        uses_owner = any(
            s.kind == "owner" for s in (*self._writers, *self._readers)
        )
        if uses_owner and not all(binds for _, _, binds, _ in compiled):
            raise ValueError(
                f"Access rule {self.name!r} uses {OWNER} in writers or readers, so every "
                f"key pattern must contain {OWNER}"
            )

    def match(self, key: str) -> tuple[str, str | None] | None:
        """Return (matching pattern, bound owner) or None."""
        for prefix, regex, _, pattern in self._compiled:
            if key.startswith(prefix):
                m = regex.match(key)
                if m is not None:
                    return pattern, m.groupdict().get("owner")
        return None


@dataclass(frozen=True)
class AccessDecision:
    """The result of an access check, with the steps that led to it."""

    allowed: bool
    operation: str
    key: str
    principal: str | None
    via: str
    rule: str | None
    pattern: str | None
    owner: str | None
    reason: str
    stage: str = ""  # registry | admin | class | rule | default | classification | none
    steps: tuple[TraceStep, ...] = ()

    def as_metadata(self) -> dict[str, Any]:
        return {
            "principal_via": self.via,
            "access_stage": self.stage,
            "access_rule": self.rule,
            "access_pattern": self.pattern,
            "owner": self.owner,
            "reason": self.reason,
        }

    def explain(self) -> str:
        who = self.principal or "<anonymous>"
        lines = [f"{self.operation} {self.key!r} as {who} (via {self.via})"]
        lines += [f"    {step}" for step in self.steps]
        lines.append(f"    => {'ALLOW' if self.allowed else 'DENY'}: {self.reason}")
        return "\n".join(lines)


def _coerce_class(value: Any) -> MemoryClass:
    return value if isinstance(value, MemoryClass) else MemoryClass(str(value))


class _ReadOnlyDict(dict):  # type: ignore[type-arg]
    """A dict that cannot be changed. Unlike MappingProxyType it can be pickled
    and deep-copied, so a policy with access rules can be too."""

    __slots__ = ()

    def _read_only(self, *args: Any, **kwargs: Any) -> NoReturn:
        raise TypeError("access policy mappings are read-only; use dataclasses.replace()")

    __setitem__ = __delitem__ = __ior__ = _read_only  # type: ignore[assignment]
    clear = pop = popitem = setdefault = update = _read_only  # type: ignore[assignment]

    def __reduce__(self) -> tuple[Any, ...]:
        return (type(self), (dict(self),))

    def __copy__(self) -> _ReadOnlyDict:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> _ReadOnlyDict:
        return self  # keys and values are strings and tuples of strings


_NO_ADMINS = (
    "the policy names no admins (pass admins=[...] with agent ids or roles, or "
    f"'{ANONYMOUS}' for code that uses the guard without an agent identity)"
)


@dataclass(frozen=True)
class AccessPolicy:
    """Access rules plus the settings that apply to every rule.

    Args:
        rules: Ordered access rules; the first match wins.
        default: ``"allow"`` or ``"deny"`` for keys no rule covers.
        admins: Selectors allowed to ``rollback()``, ``retire_if()`` and
            ``snapshot()``. When empty, nobody may. ``"<anonymous>"`` lets code
            that uses the guard without an agent identity, as in 0.3.
        principals: The registry, ``{id: [roles]}``. When given, undeclared ids
            are denied and every id named in a rule must be declared.
        class_writers: ``{MemoryClass: selectors}`` for classes only some agents
            may write, delete or promote into or out of. POLICY and
            VERIFIED_PREFERENCE are gated to ``admins`` unless an entry here
            says otherwise; ``{"verified_preference": ["*"]}`` opens one to
            everyone. Other classes are gated only when listed.
        ambient_identity: When False, ``with guard.as_agent(...)`` blocks are
            ignored and only ``principal=`` and handles carry identity.

    The policy is immutable; use ``dataclasses.replace()`` to derive a new one.
    """

    rules: Sequence[AccessRule] = ()
    default: str = "deny"
    admins: Sequence[str] = ()
    principals: Mapping[str, Iterable[str]] = field(default_factory=dict)
    class_writers: Mapping[Any, Iterable[str]] | None = None
    ambient_identity: bool = True
    # Compiled in __post_init__.
    _admin_sel: tuple[Selector, ...] = field(init=False, repr=False, compare=False)
    _registry: dict[str, frozenset[str]] = field(init=False, repr=False, compare=False)
    _class_sel: dict[MemoryClass, tuple[Selector, ...]] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        def put(name: str, value: Any) -> None:
            object.__setattr__(self, name, value)

        if self.default not in ("allow", "deny"):
            raise ValueError(f"access default must be 'allow' or 'deny', not {self.default!r}")
        put("rules", tuple(self.rules))
        for rule in self.rules:
            if not isinstance(rule, AccessRule):
                raise TypeError(f"access rules must be AccessRule objects, not {type(rule).__name__}")
        names = [r.name for r in self.rules]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"Duplicate access rule names: {dupes}")
        put("admins", (self.admins,) if isinstance(self.admins, str) else tuple(self.admins))
        put("_admin_sel", _selectors(self.admins, "admins"))
        registry: dict[str, tuple[str, ...]] = {}
        for pid, roles in dict(self.principals).items():
            roles = (roles,) if isinstance(roles, str) else tuple(roles or ())
            registry[check_id(pid)] = tuple(check_id(r) for r in roles)
        put("principals", _ReadOnlyDict(registry))
        put("_registry", {pid: frozenset(roles) for pid, roles in registry.items()})
        # POLICY and VERIFIED_PREFERENCE stay gated to the admins unless
        # class_writers says otherwise for that class.
        class_sel = {c: self._admin_sel for c in _GATED_BY_DEFAULT}
        if self.class_writers is not None:
            gated = {
                _coerce_class(c): ((s,) if isinstance(s, str) else tuple(s))
                for c, s in dict(self.class_writers).items()
            }
            put("class_writers", _ReadOnlyDict(gated))
            class_sel.update(
                {c: _selectors(s, f"class_writers[{c.value}]") for c, s in gated.items()}
            )
        put("_class_sel", class_sel)
        everything = [(f"rule {r.name!r}", s) for r in self.rules for s in (*r._writers, *r._readers)]
        everything += [("admins", s) for s in self._admin_sel]
        everything += [
            (f"class_writers[{c.value}]", s) for c, sels in class_sel.items() for s in sels
        ]
        for where, sel in everything:
            if sel.kind == "role" and not registry:
                raise ValueError(
                    f"{where}: {sel.raw!r} needs a principals registry "
                    "(roles are never taken from the caller)"
                )
            if sel.kind == "id" and registry and sel.value not in registry:
                raise ValueError(
                    f"{where} names unknown principal {sel.value!r}; declared: {sorted(registry)}"
                )
            if sel.kind == "owner" and not where.startswith("rule "):
                raise ValueError(f"{where}: {OWNER} is only valid in a rule's writers or readers")

    @staticmethod
    def _describe(sels: tuple[Selector, ...]) -> str:
        return str([s.raw for s in sels]) if sels else "none named"

    # ---- queries ------------------------------------------------------

    @property
    def registry(self) -> Mapping[str, frozenset[str]]:
        return dict(self._registry)

    def is_declared(self, pid: str) -> bool:
        reg = self._registry
        return not reg or pid in reg

    def is_admin(self, pid: str | None) -> bool:
        reg = self._registry
        roles = reg.get(pid, _NO_ROLES) if pid is not None else _NO_ROLES
        return any(s.matches(pid, roles, None) for s in self._admin_sel)

    def gated_classes(self) -> frozenset[MemoryClass]:
        return frozenset(self._class_sel)

    def may_change_class(self, principal: str | None, cls: MemoryClass | None) -> bool:
        """Whether ``principal`` passes the class gate for memory of class ``cls``."""
        sels = self._class_sel.get(cls) if cls is not None else None
        if sels is None:
            return True
        reg = self._registry
        roles = reg.get(principal, _NO_ROLES) if principal is not None else _NO_ROLES
        return any(s.matches(principal, roles, None) for s in sels)

    # ---- the decision -------------------------------------------------

    def allows(
        self,
        principal: str | None,
        operation: str,
        key: str,
        *,
        current_class: MemoryClass | None = None,
        target_class: MemoryClass | None = None,
    ) -> bool:
        """Return the authorization verdict without allocating trace steps."""
        return cast(bool, self._evaluate(
            principal, operation, key, current_class=current_class,
            target_class=target_class, record=False,
        ))

    def decide(
        self,
        principal: str | None,
        operation: str,
        key: str,
        *,
        current_class: MemoryClass | None = None,
        target_class: MemoryClass | None = None,
        via: str = "explicit",
        all_rules: bool = True,
    ) -> AccessDecision:
        """Decide one operation and record each step.

        ``all_rules=False`` leaves out the rules that did not match, which is
        what an agent's own handle shows.
        """
        return cast(AccessDecision, self._evaluate(
            principal, operation, key, current_class=current_class,
            target_class=target_class, via=via, all_rules=all_rules, record=True,
        ))

    def _evaluate(
        self,
        principal: str | None,
        operation: str,
        key: str,
        *,
        current_class: MemoryClass | None,
        target_class: MemoryClass | None,
        via: str = "explicit",
        all_rules: bool = True,
        record: bool,
    ) -> bool | AccessDecision:
        """Authoritative access algorithm shared by ``allows`` and ``decide``.

        When ``record`` is False, diagnostic strings, ``TraceStep`` lists, and
        ``AccessDecision`` objects are skipped without altering any condition.
        """
        if operation not in OPERATIONS:
            raise ValueError(f"Unknown operation {operation!r}; expected one of {sorted(OPERATIONS)}")
        steps: list[TraceStep] | None = [] if record else None

        reg = self._registry
        if principal is not None and reg and principal not in reg:
            if steps is None:
                return False
            steps.append(TraceStep("registry", f"{principal!r} is not declared", "unknown"))
            return AccessDecision(
                False, operation, key, principal, via, None, None, None,
                f"unknown principal {principal!r}", "registry", tuple(steps),
            )
        roles = reg.get(principal, _NO_ROLES) if principal is not None else _NO_ROLES
        if steps is not None and principal is not None and reg:
            steps.append(TraceStep("registry", f"{principal} roles={sorted(roles)}", "declared"))

        if operation in ADMIN_OPS:
            admin_sel = self._admin_sel
            ok = any(s.matches(principal, roles, None) for s in admin_sel)
            if steps is None:
                return ok
            allowed_by = self._describe(admin_sel)
            steps.append(TraceStep("admin", f"admins {allowed_by}", "match" if ok else "no match"))
            who = principal or "<anonymous>"
            if not admin_sel:
                why = f"nobody may {operation}: {_NO_ADMINS}"
            elif ok:
                why = f"{who} is one of admins {allowed_by}"
            else:
                why = f"{operation} requires one of admins {allowed_by}"
            return AccessDecision(
                ok, operation, key, principal, via, None, None, None,
                why, "admin", tuple(steps),
            )

        writes = operation in WRITE_OPS
        rule_name: str | None = None
        pattern: str | None = None
        owner: str | None = None
        stage = ""
        why = ""
        for rule in self.rules:
            hit = rule.match(key)
            if hit is None:
                if steps is not None and all_rules:
                    steps.append(TraceStep("rule", f"{rule.name} keys={list(rule.keys)}", "no match"))
                continue
            pattern, owner = hit
            sels = rule._writers if writes else rule._readers
            ok = any(s.matches(principal, roles, owner) for s in sels)
            if steps is None:
                if not ok:
                    return False
                break
            list_name = "writers" if writes else "readers"
            raw = list(rule.writers if writes else rule.readers)
            bound = f" (owner={owner})" if owner is not None else ""
            steps.append(TraceStep("rule", f"{rule.name} keys={list(rule.keys)}", f"match {pattern!r}{bound}"))
            steps.append(TraceStep(list_name, str(raw), "match" if ok else "no match"))
            who = principal or "<anonymous>"
            if ok:
                stage, rule_name = "rule", rule.name
                why = f"{who} is in {list_name} of {rule.name!r}"
                break
            why = f"{who} is not in {list_name} {raw} of {rule.name!r}"
            if owner is not None and not is_valid_id(owner):
                why += f" ({owner!r} is not a valid agent id, so no agent owns it)"
            return AccessDecision(
                False, operation, key, principal, via, rule.name, pattern, owner,
                why, "rule", tuple(steps),
            )
        else:
            ok = self.default == "allow"
            if steps is None:
                if not ok:
                    return False
            else:
                steps.append(TraceStep("default", f"no access rule matches {key!r}", self.default))
                why = f"no access rule covers {key!r}; default {self.default}"
                stage = "default"
                if not ok:
                    return AccessDecision(
                        False, operation, key, principal, via, None, None, None,
                        why + " (add an AccessRule for it)", "default", tuple(steps),
                    )

        if writes:
            checked = (current_class,) if current_class == target_class else (current_class, target_class)
            for cls in checked:
                if cls is None:
                    continue
                class_sels = self._class_sel.get(cls)
                if class_sels is None:
                    continue
                ok = any(s.matches(principal, roles, None) for s in class_sels)
                if steps is None:
                    if not ok:
                        return False
                    continue
                allowed_by = self._describe(class_sels)
                steps.append(TraceStep("class", f"{cls.value} writers {allowed_by}", "match" if ok else "no match"))
                if not ok:
                    who = principal or "<anonymous>"
                    if not class_sels:
                        why = (f"{who} may not {operation} class {cls.value}: nobody may change it, "
                               f"because {_NO_ADMINS} and class_writers names nobody for it")
                    else:
                        why = f"{who} may not {operation} class {cls.value} (class_writers {allowed_by})"
                    # Name what denied, not the key rule that allowed the operation.
                    return AccessDecision(
                        False, operation, key, principal, via, f"class_writers[{cls.value}]",
                        None, owner, why, "class", tuple(steps),
                    )
        if steps is None:
            return True
        return AccessDecision(
            True, operation, key, principal, via, rule_name, pattern, owner,
            why, stage, tuple(steps),
        )


__all__ = ["AccessDecision", "AccessPolicy", "AccessRule", "Selector"]
