# Contributing

1. Open an issue describing the change before large PRs.
2. Keep engines pure-stdlib and offline; no network calls in detection paths.
3. Add or update tests under tests/ for any rule change.
4. Run `python -m pytest tests/ -q` before submitting.
5. New detection rules must include a positive and a benign-negative test sample.
