"""Honor overrides of the former flat adapter without importing the facade."""

import sys


def override(name, default):
    return vars(sys.modules[__package__]).get(name, default)
