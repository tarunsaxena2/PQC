"""
const_resolver.py - constant propagation for Python files (Solo plan, Day 4).

Turns a variable used as a key size into a number, e.g.

    KEY_BITS = 2 ** 11                  # module constant (arithmetic allowed)
    def make(size=3072): ...            # parameter default
    half = KEY_BITS // 2                # derived value
    getPrime(half)                      # -> 1024

resolve_expr() returns (value, kind) where kind says how sure we are:
    "literal"            the expression is a plain int in the call itself
    "resolved_constant"  a name that points to one plain int (assignment/default)
    "inferred"           the value needed arithmetic or several hops
    (None, "unknown")    anything else: calls, loops, unknown names, conflicts

Nothing is ever executed: values come from the syntax tree only.
"""
import ast

MAX_DEPTH = 6
MAX_VALUE = 1 << 20          # refuse absurd results such as 9 ** 9 ** 9
_BINOPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.FloorDiv: lambda a, b: a // b if b else None,
    ast.Pow: lambda a, b: a ** b if 0 <= b <= 64 else None,
    ast.LShift: lambda a, b: a << b if 0 <= b <= 32 else None,
    ast.RShift: lambda a, b: a >> b if 0 <= b <= 64 else None,
}
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


class Resolver:
    """Resolve names inside one parsed module."""

    def __init__(self, tree):
        self.tree = tree
        self.parent = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parent[child] = node

    # ---- scopes -----------------------------------------------------------
    def enclosing_functions(self, node):
        """Enclosing function defs, innermost first."""
        out = []
        cur = self.parent.get(node)
        while cur is not None:
            if isinstance(cur, _FUNCS):
                out.append(cur)
            cur = self.parent.get(cur)
        return out

    @staticmethod
    def _own_statements(scope):
        """Assignments that belong to this scope (not to nested functions)."""
        body = scope.body if hasattr(scope, "body") else []
        stack = list(body)
        while stack:
            st = stack.pop(0)
            if isinstance(st, (ast.Assign, ast.AnnAssign)):
                yield st
            if isinstance(st, _FUNCS + (ast.ClassDef,)):
                continue                       # nested scope: not ours
            for field in ("body", "orelse", "finalbody", "handlers"):
                stack.extend(getattr(st, field, []) or [])

    @staticmethod
    def _assigned_value(st, name):
        """The value node if st is a simple `name = value`, else None."""
        if isinstance(st, ast.Assign):
            if len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                    and st.targets[0].id == name:
                return st.value
        elif isinstance(st, ast.AnnAssign):
            if isinstance(st.target, ast.Name) and st.target.id == name and st.value:
                return st.value
        return None

    @staticmethod
    def _param_default(fn, name):
        """Default value node of parameter `name`, else None."""
        a = fn.args
        pos = a.posonlyargs + a.args
        for arg, default in zip(pos[len(pos) - len(a.defaults):], a.defaults):
            if arg.arg == name:
                return default
        for arg, default in zip(a.kwonlyargs, a.kw_defaults):
            if arg.arg == name and default is not None:
                return default
        return None

    def _candidates(self, name, scope, before_line):
        """Value nodes bound to `name` in one scope (module or function)."""
        found = []
        if isinstance(scope, _FUNCS):
            d = self._param_default(scope, name)
            if d is not None:
                found.append(d)
        for st in self._own_statements(scope):
            if before_line is not None and st.lineno >= before_line \
                    and isinstance(scope, _FUNCS):
                continue
            v = self._assigned_value(st, name)
            if v is not None:
                found.append(v)
        return found

    def _is_bound_here(self, name, scope):
        """True if `name` is a parameter or assigned (any way) in this scope."""
        if isinstance(scope, _FUNCS):
            a = scope.args
            params = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
            if name in params:
                return True
        for node in ast.walk(scope):
            if isinstance(node, ast.Name) and node.id == name \
                    and isinstance(node.ctx, ast.Store):
                return True
        return False

    # ---- evaluation -------------------------------------------------------
    def resolve_expr(self, expr, call_node, _depth=0):
        """Return (int value | None, kind) for an expression at a call site."""
        if _depth > MAX_DEPTH:
            return None, "unknown"
        if isinstance(expr, ast.Constant):
            if type(expr.value) is int:
                return expr.value, "literal"
            return None, "unknown"
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.USub, ast.UAdd)):
            v, k = self.resolve_expr(expr.operand, call_node, _depth + 1)
            if v is None:
                return None, "unknown"
            return (-v if isinstance(expr.op, ast.USub) else v), "inferred"
        if isinstance(expr, ast.BinOp) and type(expr.op) in _BINOPS:
            a, _ = self.resolve_expr(expr.left, call_node, _depth + 1)
            b, _ = self.resolve_expr(expr.right, call_node, _depth + 1)
            if a is None or b is None:
                return None, "unknown"
            v = _BINOPS[type(expr.op)](a, b)
            if v is None or abs(v) > MAX_VALUE:
                return None, "unknown"
            return v, "inferred"
        if isinstance(expr, ast.Name):
            return self._resolve_name(expr.id, call_node, _depth)
        return None, "unknown"

    def _resolve_name(self, name, call_node, depth):
        scopes = self.enclosing_functions(call_node) + [self.tree]
        for scope in scopes:
            line = call_node.lineno if isinstance(scope, _FUNCS) else None
            cands = self._candidates(name, scope, line)
            if not cands:
                if self._is_bound_here(name, scope):
                    return None, "unknown"      # parameter without default etc.
                continue
            values = []
            for node in cands:
                v, k = self.resolve_expr(node, call_node, depth + 1)
                values.append((v, k))
            if isinstance(scope, _FUNCS):
                v, k = values[-1]                # last assignment before the call
            else:
                distinct = {v for v, _ in values}
                if len(distinct) != 1 or None in distinct:
                    return None, "unknown"       # reassigned to different values
                v, k = values[0]
            if v is None:
                return None, "unknown"
            return v, ("resolved_constant" if k in ("literal", "resolved_constant")
                       else "inferred")
        return None, "unknown"
