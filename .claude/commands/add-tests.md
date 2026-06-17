Add tests for: $ARGUMENTS

Rules:
- Follow existing test patterns in `backend/authgate/tests/`
- Place tests in the correct tier: `e2e/` (API + real adapters), `integration/` (adapters + views), `unit/` (isolated, fake adapters)
- If a new fake is reusable, add it to `tests/fakes.py`. Otherwise keep it in the test file.
- Place tests in thematic order within the file
- Do NOT run the tests unless explicitly asked
