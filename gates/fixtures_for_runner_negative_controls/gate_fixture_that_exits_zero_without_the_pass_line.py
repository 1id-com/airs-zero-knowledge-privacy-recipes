"""Fixture for the regression runner's own test (gate H0.2): exits 0 but never prints the ALL ... PASS line (as a gutted or silently
broken gate would). The runner must report FAIL."""
print("fixture did some work but never printed the final line")
