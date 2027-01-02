export const routes = {
  'GET /items/:id': 'ItemController.findOne',
  'POST /items/upload': 'ItemController.upload',
  'POST /items/lookup': { action: 'items/lookup' },
}
