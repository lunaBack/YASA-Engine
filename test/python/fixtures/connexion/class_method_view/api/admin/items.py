import os


class _Cursor:
    def execute(self, sql):
        return sql


cursor = _Cursor()


def list_items(query):
    os.system(query)


def get(item_id):
    cursor.execute("SELECT * FROM items WHERE id = '" + item_id + "'")
