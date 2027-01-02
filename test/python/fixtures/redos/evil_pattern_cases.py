import re
import regex

EVIL_COMPILED = re.compile(r"(a+)+")
UNUSED_EVIL = re.compile(r"(b+)+")
REGEX_EVIL = regex.compile(r"(a+)+")
REGEX_TIMED_EVIL = regex.compile(r"(a+)+", timeout=0.5)


def run_evil_patterns(request):
    text = request.args.get("text")
    EVIL_COMPILED.fullmatch(text)
    EVIL_COMPILED.search(text)
    EVIL_COMPILED.match(text)
    EVIL_COMPILED.sub("", text)
    re.fullmatch(EVIL_COMPILED, text)
    re.search(EVIL_COMPILED, text)
    re.search(r"(a+)+$", text)
    re.match(r"^(a+)+!$", text)
    re.fullmatch(r"(\w+)*", text)
    re.fullmatch(r"(a|aa)+", text)
    re.fullmatch(r"(foo|foofoo)+", text)
    re.fullmatch(r"(ab|a|b)+", text)
    re.search(r"(a+){2,}$", text)
    re.search(r"(.*a){2,}$", text)
    re.search(r".*.*=", text)
    re.fullmatch(r"([a+]+)+", text)
    re.search(r"(?=(a+)+$)", text)
    re.search(r"(?>((a+)+))x$", text)
    re.search(r"(?>((a+)+$))", text)
    REGEX_TIMED_EVIL.fullmatch(text)
    REGEX_TIMED_EVIL.fullmatch(text, timeout=0)
    REGEX_EVIL.finditer(text, None, None, False, False, None, 0.5)


def mixed_candidate_matrix(request, cond):
    text = request.args.get("text")
    dyn = request.args.get("pat")
    m1 = re.compile("^ok$") if cond else dyn
    re.fullmatch(m1, text)
    m2 = dyn if cond else re.compile("^ok$")
    re.fullmatch(m2, text)
    m3 = re.compile("^ok$") if cond else r"(a+)+$"
    re.search(m3, text)
    m4 = r"(a+)+$" if cond else re.compile("^ok$")
    re.search(m4, text)
    m5 = re.compile(r"(a+)+") if cond else "^ok$"
    re.fullmatch(m5, text)
    m6 = "^ok$" if cond else re.compile(r"(a+)+")
    re.fullmatch(m6, text)


def subject_len_guard_cases(request):
    text = request.args.get("text")
    if len(text) <= 100:
        EVIL_COMPILED.fullmatch(text)
    if len(text) <= 16:
        EVIL_COMPILED.fullmatch(text)


def shadowed_len_guard(request, len):
    text = request.args.get("text")
    if len(text) <= 16:
        return EVIL_COMPILED.fullmatch(text)
    return None


def safe_evil_guards(request):
    text = request.args.get("text")
    EVIL_COMPILED.fullmatch("constant_literal")
    EVIL_COMPILED.fullmatch(text, 5, 5)
    regex.fullmatch(r"(a+)+", text, timeout=0.5)
    REGEX_EVIL.fullmatch(text, timeout=1.0)
    re.fullmatch(r"^[a-z0-9_]+$", text)
    re.fullmatch(r"(foo|bar)+", text)
    re.fullmatch(r"(foo|foobar)+", text)
    re.fullmatch(r"(ab|a)+", text)
    re.fullmatch(r"(\w|\d)+", text)
    re.fullmatch(r"(?i)(a|A)+", text)
    re.fullmatch(r"\(a\+\)\+", text)
    re.fullmatch(r"[a+]+", text)
    re.fullmatch(r"(a{1,2}){1,2}", text)
    re.fullmatch(r"([a-z]+,\s*)+", text)


def safe_evil_early_return(request):
    text = request.args.get("text")
    if len(text) > 16:
        return None
    return EVIL_COMPILED.fullmatch(text)


def forwarded_compile_and_pos_timeout(request):
    text = request.args.get("text")
    second = re.compile(EVIL_COMPILED)
    second.fullmatch(text)
    safe_pos = regex.compile(r"(a+)+", 0, False, None, 0.5)
    safe_pos.fullmatch(text)
    bad_pos = regex.compile(r"(a+)+", 0, False, None, 0)
    bad_pos.fullmatch(text)
    retimed = regex.compile(REGEX_EVIL, timeout=0.5)
    retimed.fullmatch(text)
