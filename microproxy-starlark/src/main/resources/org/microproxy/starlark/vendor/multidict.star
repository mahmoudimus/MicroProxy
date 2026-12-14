
"""Public multidict module with its existing exports."""

load("@stdlib//larky", "larky")
load("@stdlib//operator", "operator")
load("@stdlib//types", "types")
load("@vendor//option/result", "Error", "Ok")
load(
    "@vendor//_multidict_core",
    "CIMultiDict",
    "CIMultiDictProxy",
    "MultiDict",
    "MultiDictProxy",
    "getversion",
    "istr",
    "multidict",
)
