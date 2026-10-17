from .service import save


def handle(key, data):
    return save(key, data)
