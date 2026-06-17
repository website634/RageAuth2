Add a FastAPI dependency for: $ARGUMENTS

1. Add the dependency following the pattern in `entrypoints/fastapi/dependencies.py`
2. Update every call of `app_factory` (in code and tests) to include the new dependency
