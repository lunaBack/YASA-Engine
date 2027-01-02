class MethodView:
    @classmethod
    def as_view(cls, name):
        def view(*args, **kwargs):
            self = cls()
            return self.get(*args, **kwargs)

        view.view_class = cls
        return view


class BookItemsView(MethodView):
    def get(self, item_id):
        return eval(item_id)
