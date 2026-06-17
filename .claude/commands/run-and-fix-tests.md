Run all backend tests and fix any failures.

1. Activate the venv in `backend/authgate/`
2. Run fast tests first: `pytest -m "not slow"`
3. If all pass, run slow tests: `pytest -m "slow"`
4. Fix any failures until all tests pass
