import re
import re as rx
import regex
import sys
from re import search


class _StubRouter:
    def get(self, _path):
        def decorator(fn):
            return fn
        return decorator


router = _StubRouter()
ALLOWED_PATTERNS = {"^foo$", "^bar$"}
MUTATED_PATTERNS = {"^ok$"}
MUTATED_DICT = {"k": 1}


def flask_dynamic_search(request):
    pat = request.args.get("p")
    return re.search(pat, "hello world")


def django_dynamic_compile(request):
    pat = request.GET["pat"]
    return re.compile(pat)


def cli_dynamic_sub():
    pat = input()
    return re.sub(pat, "", "hello")


def argv_dynamic_regex():
    pat = sys.argv[1]
    return regex.match(pat, "hello")


@router.get("/items")
def fastapi_alias_findall(pat):
    return rx.findall(pat, "hello world")


def imported_search_kwarg(request):
    pat = request.args.get("q")
    return search(pattern=pat, string="hello")


def partial_escape_concat(request):
    safe_part = re.escape(request.args.get("a"))
    raw_part = request.args.get("b")
    return re.search(safe_part + raw_part, "hello")


def pattern_len_guard_still_unsafe(request):
    pat = request.args.get("p")
    if len(pat) <= 64:
        return re.search(pat, "hello")
    return None


def unverified_allowlist_still_unsafe(request, dynamic_allowed):
    pat = request.args.get("p")
    if pat in dynamic_allowed:
        return re.search(pat, "hello")
    return None


def mutated_allowlist_unsafe(request):
    pat = request.args.get("p")
    MUTATED_PATTERNS.add(pat)
    if pat in MUTATED_PATTERNS:
        return re.search(pat, "hello")
    return None


def mutated_dict_allowlist_unsafe(request):
    pat = request.args.get("p")
    MUTATED_DICT[pat] = True
    if pat in MUTATED_DICT:
        return re.search(pat, "hello")
    return None


def allowlist_alias_matrix(request, cond):
    pat = request.args.get("p")
    a1 = {"^ok$"}
    a1.add(pat)
    if pat in a1:
        re.search(pat, "hello")

    a2 = {"^ok$"}
    alias2 = a2
    alias2.add(pat)
    if pat in a2:
        re.search(pat, "hello")

    a3 = {"^ok$"}
    alias3 = a3
    a3.add(pat)
    if pat in alias3:
        re.search(pat, "hello")

    a4 = {"^ok$"}
    alias4 = a4
    if cond:
        alias4.add(pat)
    if pat in a4:
        re.search(pat, "hello")

    a5 = {"^ok$"}
    copy5 = a5.copy()
    copy5.add(pat)
    if pat in a5:
        re.search(pat, "hello")

    a6 = {"^ok$"}
    if pat in a6:
        re.search(pat, "hello")


def regex_finditer_and_empty_spread(request):
    pat = request.args.get("p")
    regex.finditer(pat, "hello", 0, None, None, False, False, None, 0.5)
    regex.finditer(pat, "hello", 0, None, None, False, False, 0.5)
    re.search(pat, "hello", *(), **{})
    regex.search(pat, "hello", timeout=0)
    regex.search(pat, "hello", timeout=-1)


def invalid_calls_zero_findings(request):
    pat = request.args.get("p")
    re.search(pat)
    re.search(pat, "hello", string="other")
    re.sub(pat, "a", "hello", repl="b")
    re.search(pat, "hello", timeout=0.5)
    re.compile(pat, timeout=0.5)


def safe_dynamic_cases(request):
    pat = request.args.get("p")
    re.search(re.escape(pat), "hello")
    re.search("^" + re.escape(pat) + "$", "hello")
    if pat in ALLOWED_PATTERNS:
        re.search(pat, "hello")
    if pat in ("^a$", "^b$"):
        re.search(pat, "hello")
    regex.search(pat, "hello", timeout=0.5)
    regex.search(pat, "hello", 0, None, None, False, None, 0.5)
    re.search(r"^[a-z]+$", "hello")


def safe_early_return_allowlist(request):
    pat = request.args.get("p")
    if pat not in ALLOWED_PATTERNS:
        return None
    return re.search(pat, "hello")


def branch_joined_collection_alias_matrix(request, cond):
    pat = request.args.get("p")
    a1 = {"^a$"}
    b1 = {"^b$"}
    if cond:
        alias1 = a1
    else:
        alias1 = b1
    alias1.add(pat)
    if pat in a1:
        re.search(pat, "hello")
    if pat in b1:
        re.search(pat, "hello")

    a2 = {"^a$"}
    b2 = {"^b$"}
    if cond:
        alias2 = b2
    else:
        alias2 = a2
    alias2.add(pat)
    if pat in a2:
        re.search(pat, "hello")
    if pat in b2:
        re.search(pat, "hello")

    a3 = {"^a$"}
    b3 = {"^b$"}
    alias3 = a3 if cond else b3
    alias3.add(pat)
    if pat in a3:
        re.search(pat, "hello")
    if pat in b3:
        re.search(pat, "hello")

    a4 = {"^a$"}
    c4 = a4.copy()
    c4.add(pat)
    if pat in a4:
        re.search(pat, "hello")

    t5 = ("^a$", "^b$")
    if pat in t5:
        re.search(pat, "hello")


def literal_spread_cases(request):
    pat = request.args.get("p")
    re.search(*(pat, "hello"))
    re.search(**{"pattern": pat, "string": "hello"})


def partial_alias_trust_matrix(request, cond, other):
    pat = request.args.get("p")
    u1 = {"^a$"}
    if cond:
        al1 = u1
    else:
        al1 = other
    al1.add(pat)
    if pat in u1:
        re.search(pat, "hello")

    u2 = {"^a$"}
    if cond:
        al2 = other
    else:
        al2 = u2
    al2.add(pat)
    if pat in u2:
        re.search(pat, "hello")

    u3 = {"^a$"}
    al3 = u3 if cond else set()
    al3.add(pat)
    if pat in u3:
        re.search(pat, "hello")

    u4 = {"^a$"}
    al4 = set()
    if cond:
        al4 = u4
    al4.add(pat)
    if pat in u4:
        re.search(pat, "hello")

    u5 = {"^a$"}
    c5 = u5.copy()
    c5.add(pat)
    if pat in u5:
        re.search(pat, "hello")


def sequential_alias_mutation(request, cond):
    pat = request.args.get("p")
    a = {"^a$"}
    b = {"^b$"}
    alias = a if cond else b
    a.add("^fixed$")
    alias.add(pat)
    if pat in b:
        re.search(pat, "hello")


def sequential_alias_mutation_ifelse(request, cond):
    pat = request.args.get("p")
    a = {"^a$"}
    b = {"^b$"}
    if cond:
        alias = a
    else:
        alias = b
    a.add("^fixed$")
    alias.add(pat)
    if pat in b:
        re.search(pat, "hello")
