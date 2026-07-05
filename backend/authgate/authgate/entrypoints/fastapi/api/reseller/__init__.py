from fastapi import FastAPI

from . import endpoints


def create_app():
    app = FastAPI()
    app.include_router(endpoints.router)
    return app
