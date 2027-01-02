import os


class _Cursor:
    def execute(self, sql):
        return sql


cursor = _Cursor()


def list_orders(filter_expr):
    cursor.execute("SELECT * FROM orders WHERE " + filter_expr)


def create_order(payload, body=None):
    os.popen(payload['cmd'])
    if body:
        os.popen(body)
