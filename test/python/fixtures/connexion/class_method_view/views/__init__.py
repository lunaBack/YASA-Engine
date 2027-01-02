class MethodView:
    @classmethod
    def as_view(cls, name):
        def view(*args, **kwargs):
            self = cls()
            return self.get(*args, **kwargs)

        view.view_class = cls
        return view


class BooksView(MethodView):
    def get(self, book_id):
        return eval(book_id)
