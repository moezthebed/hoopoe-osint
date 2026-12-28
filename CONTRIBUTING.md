# Contributing

```sh
git clone https://github.com/moezthebed/hoopoe-osint
cd hoopoe-osint
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[phone]"
python -m unittest discover -s tests
```

GitHub also runs `ruff check` and `mypy` with the settings in `pyproject.toml`.

The tests need no network and no keys. Two more checks sit beside them:

- `python tests/break_it.py` switches off each safety rule in turn and checks that the tests notice. If you add a rule, add a line there. It takes a minute or two.
- `python tests/live_accuracy.py` asks the real username sites about real and made-up accounts. Run it when you change one of them.

## Adding a source

Sources live in `src/hoopoe_osint/sources.py`. A new one needs:

1. **A documented public API or page that allows this use.** No logins, no scraping behind a block, no password-reset probing. Set `terms` from the provider's own page.
2. **An honest origin.** If it republishes a dataset Hoopoe already reads, give it the same `origin`, so the two are not counted as separate proof.
3. **The made-up name test** (`control=True`) if it says whether an account exists.
4. **A clear difference between "nothing held" and "could not check".** A rate limit is never an absence.
5. **Tests with made-up data.** Use `example.com`, documentation IP ranges and names nobody has.

Never commit a key, a real case, or a real person's details.
