"""Fixture for the regression runner's own test (gate H0.2): a gate that fails by raising. The runner must report FAIL (exit code 1)."""
raise AssertionError("fixture failure on purpose")
