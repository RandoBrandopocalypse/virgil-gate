# Contributing

Bug reports and corrections are welcome. A report is most useful when it includes the command you ran, the input, what you expected, and what happened.

1. Open an issue or a pull request.
2. Run the offline test suite: `python -m unittest discover -s tests -t . -v`. It needs Python 3.12 or newer and no network. The fixtures are signed with a published TEST-ONLY dummy key; never put a real key in the repo.
3. If you touch the fixtures, regenerate them with `python scripts/make_fixtures.py` and commit the result; CI checks that they are reproducible.
4. Keep the guarantees intact: the contract is checked first, missing or unverified input stages nothing, and nothing is ever executed or installed.
5. Add a CHANGELOG.md entry under Unreleased for behavior changes.

By contributing you agree your change is released under the MIT license in `LICENSE`.
