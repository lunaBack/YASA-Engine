class BooksView:
    def get(self, book_id):
        # Decoy under views.books; MethodViewResolver('views') resolves views.BooksView.get
        return eval(book_id)
