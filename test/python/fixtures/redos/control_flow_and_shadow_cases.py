import re
from re import search


def maybe_fail():
    raise ValueError("fail")


class RequestHandler:
    def get_argument(self, _name):
        return ""


class CustomRe:
    def search(self, _pat, _text):
        return None


def dead_code_after_return(request):
    pat = request.args.get("p")
    return None
    re.search(pat, "hello")


def guard_invalidated_by_reassign(request):
    pat = request.args.get("p")
    if pat in ("^ok$",):
        pat = request.args.get("p2")
        return re.search(pat, "hello")
    return None


def try_finally_risky_path(request):
    pat = request.args.get("p")
    try:
        if request.args.get("flag"):
            pat = "^safe$"
            return None
        maybe_fail()
    except ValueError:
        pat = request.args.get("fallback")
        raise RuntimeError("boom")
    finally:
        re.search(pat, "hello")


def try_finally_swallowed_safe(request):
    pat = request.args.get("p")
    try:
        pat = "^safe$"
    except ValueError:
        pat = "^safe$"
    finally:
        return re.search(pat, "hello")


def chained_and_annotation():
    a = b = input()
    b: str
    return re.search(b, "hello")


def persisted_escaped_template(request):
    q = request.args.get("q")
    text = request.args.get("text")
    tpl = f"({re.escape(q)}+)+$"
    return re.search(tpl, text)


def assigned_re_alias(request):
    s = re.search
    return s(request.args.get("p"), "hello")


def shadowed_builtins(request):
    def input():
        return "^const$"

    pat = input()
    return re.search(pat, "hello")


def shadowed_local_re(request):
    re = CustomRe()
    return re.search(request.args.get("p"), "hello")


def shadowed_param_re(re, request):
    return re.search(request.args.get("p"), "hello")


def rebind_import_clears_re(request):
    from other_mod import search
    return search(request.args.get("p"), "hello")


def reassigned_compiled_safe(request):
    text = request.args.get("text")
    p = re.compile(r"(a+)+")
    p = re.compile(r"^[a-z]+$")
    return p.fullmatch(text)


def branch_merge_matrix(request, cond):
    text = request.args.get("text")
    if cond:
        p1 = re.compile(r"^[a-z]+$")
    else:
        p1 = re.compile(r"(a+)+")
    p1.fullmatch(text)

    if cond:
        p2 = re.compile(r"(a+)+")
    else:
        p2 = re.compile(r"^[a-z]+$")
    p2.fullmatch(text)

    p3 = re.compile(r"(a+)+")
    if cond:
        p3 = re.compile(r"^[a-z]+$")
    p3.fullmatch(text)

    p4 = re.compile(r"(a+)+")
    if cond:
        p4 = re.compile(r"^[a-z]+$")
    else:
        p4 = re.compile(r"^[0-9]+$")
    p4.fullmatch(text)

    p5 = re.compile(r"(a+)+") if cond else re.compile(r"^[a-z]+$")
    p5.fullmatch(text)


class ClassScopeLeakCheck:
    re = CustomRe()

    def method(self, request):
        return re.search(request.args.get("p"), "hello")


class SearchHandler(RequestHandler):
    def get(self):
        q = self.get_argument("q")
        return re.search(q, "hello")


def indexed_store_except_indexerror(request, items):
    pat = request.args.get("p")
    try:
        items[0] = 1
        pat = "^safe$"
    except IndexError:
        return re.search(pat, "hello")
    return None


def attr_store_except_attrerror(request, obj):
    pat = request.args.get("p")
    try:
        obj.x = 1
        pat = "^safe$"
    except AttributeError:
        return re.search(pat, "hello")
    return None


def unpack_store_except_valueerror(request, seq):
    pat = request.args.get("p")
    try:
        a, b = seq
        pat = "^safe$"
    except ValueError:
        return re.search(pat, "hello")
    return None
