import os
from connexion import App, request

app = App(__name__)
app.add_api('openapi.yaml')


def may_raise(cond=False):
    if cond:
        raise ValueError('boom')


class SafeReq:
    args = {'cmd': 'safe'}


def if_then_else_proxy(cond=True):
    if cond:
        r = request
    else:
        r = SafeReq()
    os.system(r.args.get('cmd'))


def if_else_then_proxy(cond=True):
    if cond:
        r = SafeReq()
    else:
        r = request
    os.system(r.args.get('cmd'))


def if_no_else_proxy(cond=True):
    r = SafeReq()
    if cond:
        r = request
    os.system(r.args.get('cmd'))


def both_safe(cond=True):
    if cond:
        r = SafeReq()
    else:
        r = SafeReq()
    os.system(r.args.get('cmd'))


def try_alias_except():
    r = SafeReq()
    try:
        r = request
        may_raise(True)
    except ValueError:
        os.system(r.args.get('cmd'))


def try_finally_alias():
    r = SafeReq()
    try:
        may_raise(True)
    finally:
        r = request
        os.system(r.args.get('cmd'))


def try_finally_safe_overwrite():
    try:
        r = request
    finally:
        r = SafeReq()
    os.system(r.args.get('cmd'))


def nested_try_if_except(cond=True):
    r = SafeReq()
    try:
        if cond:
            r = request
            may_raise(True)
    except ValueError:
        os.system(r.args.get('cmd'))


def try_finally_branch_alias(cond=True):
    r = SafeReq()
    try:
        may_raise()
    finally:
        if cond:
            r = request
        else:
            r = request
    os.system(r.args.get('cmd'))


def exceptional_proxy():
    try:
        r = request
        may_raise(True)
        r = SafeReq()
    finally:
        os.system(r.args.get('cmd'))


def conditional_return_proxy(cond=True):
    try:
        r = request
        if cond:
            return
        r = SafeReq()
    finally:
        os.system(r.args.get('cmd'))


def handler_return_proxy(cond=True):
    r = SafeReq()
    try:
        may_raise(cond)
    except ValueError:
        r = request
        return
    finally:
        os.system(r.args.get('cmd'))


def nested_handler_reraise_proxy():
    r = SafeReq()
    try:
        try:
            may_raise(True)
        except ValueError:
            r = request
            raise
    except ValueError:
        os.system(r.args.get('cmd'))


def bare_return_no_except_leak():
    r = SafeReq()
    try:
        try:
            r = request
            return
        finally:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def return_none_no_except_leak():
    r = SafeReq()
    try:
        try:
            r = request
            return None
        finally:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def return_call_leaks_to_outer_except():
    r = SafeReq()
    try:
        try:
            r = request
            return may_raise(True)
        finally:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def nested_reraise_safe_finally():
    safe = SafeReq()
    r = safe
    try:
        try:
            may_raise(True)
        except ValueError:
            r = request
            raise
        finally:
            r = safe
    except ValueError:
        os.system(r.args.get('cmd'))


def if_throw_cond():
    r = SafeReq()
    try:
        r = request
        if may_raise(True):
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def if_throw_cond_compound():
    r = SafeReq()
    try:
        r = request
        if may_raise(True) == 1:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def if_det_cond_no_throw():
    r = SafeReq()
    flag = True
    try:
        r = request
        if flag:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def inner_fin_raise():
    r = SafeReq()
    try:
        try:
            x = 1
        finally:
            r = request
            raise ValueError('boom')
    except ValueError:
        os.system(r.args.get('cmd'))


def inner_fin_call_raise():
    r = SafeReq()
    try:
        try:
            x = 1
        finally:
            r = request
            may_raise(True)
    except ValueError:
        os.system(r.args.get('cmd'))


def inner_fin_return():
    r = SafeReq()
    try:
        try:
            x = 1
        finally:
            r = request
            return
    finally:
        os.system(r.args.get('cmd'))


def if_div_zero_cond():
    r = SafeReq()
    divisor = 0
    try:
        r = request
        if 1 / divisor:
            pass
    except ZeroDivisionError:
        os.system(r.args.get('cmd'))


def if_mod_zero_cond():
    r = SafeReq()
    divisor = 0
    try:
        r = request
        if 1 % divisor:
            pass
    except ZeroDivisionError:
        os.system(r.args.get('cmd'))


def if_bool_cond_no_throw():
    r = SafeReq()
    flag = True
    try:
        r = request
        if flag and not False:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def catchall_clears_fin_raise():
    safe = SafeReq()
    r = safe
    try:
        try:
            r = request
            raise ValueError('handled')
        except:
            r = safe
        finally:
            raise RuntimeError('fin')
    except RuntimeError:
        os.system(r.args.get('cmd'))


def catchall_sets_fin_raise():
    safe = SafeReq()
    r = safe
    try:
        try:
            raise ValueError('handled')
        except:
            r = request
        finally:
            raise RuntimeError('fin')
    except RuntimeError:
        os.system(r.args.get('cmd'))


def catchall_clears_fin_return():
    safe = SafeReq()
    r = safe
    try:
        try:
            r = request
            raise ValueError('handled')
        except:
            r = safe
        finally:
            return
    finally:
        os.system(r.args.get('cmd'))


def typed_mismatch_no_as():
    safe = SafeReq()
    r = safe
    try:
        r = request
        raise KeyError('k')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def typed_mismatch_with_as():
    safe = SafeReq()
    r = safe
    try:
        r = request
        raise KeyError('k')
    except ValueError as exc:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def typed_match_clears_alias():
    safe = SafeReq()
    r = safe
    try:
        try:
            r = request
            raise ValueError('handled')
        except ValueError:
            r = safe
        finally:
            raise RuntimeError('fin')
    except RuntimeError:
        os.system(r.args.get('cmd'))


def if_is_none_decoy():
    r = SafeReq()
    value = None
    try:
        r = request
        if value is None:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def if_is_not_none_decoy():
    r = SafeReq()
    value = None
    try:
        r = request
        if value is not None:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def if_call_is_none_throw():
    r = SafeReq()
    try:
        r = request
        if may_raise(True) is None:
            pass
    except ValueError:
        os.system(r.args.get('cmd'))


def mixed_nested_if_raise():
    safe = SafeReq()
    r = safe
    flag = True
    try:
        r = request
        if flag:
            raise KeyError('escapes')
        raise ValueError('handled')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def may_raise_key_error(cond=False):
    if cond:
        raise KeyError('escapes')


def mixed_nested_if_call():
    safe = SafeReq()
    r = safe
    flag = True
    try:
        r = request
        if flag:
            may_raise_key_error(True)
        raise ValueError('handled')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def mixed_nested_try_raise():
    safe = SafeReq()
    r = safe
    try:
        try:
            r = request
            raise KeyError('escapes')
        except TypeError:
            pass
        raise ValueError('handled')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def det_if_matched_raise():
    safe = SafeReq()
    r = safe
    flag = True
    try:
        r = request
        if flag:
            marker = 1
        raise ValueError('handled')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def det_if_else_matched_raise():
    safe = SafeReq()
    r = safe
    flag = True
    try:
        r = request
        if flag:
            marker = 1
        else:
            marker = 2
        raise ValueError('handled')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def nested_raise_call_arg():
    safe = SafeReq()
    r = safe
    flag = True
    try:
        r = request
        if flag:
            raise ValueError(may_raise_key_error(True))
        raise ValueError('handled')
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def raise_div_zero_arg():
    safe = SafeReq()
    r = safe
    divisor = 0
    try:
        r = request
        raise ValueError(1 / divisor)
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))


def raise_local_arg_cleared():
    safe = SafeReq()
    r = safe
    msg = 'handled'
    try:
        r = request
        raise ValueError(msg)
    except ValueError:
        r = safe
    finally:
        os.system(r.args.get('cmd'))
