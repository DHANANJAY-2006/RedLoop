from techniques import brute_force, path_traversal, sqli

TECHNIQUES = {
    "sqli": sqli,
    "path_traversal": path_traversal,
    "brute_force": brute_force,
}

__all__ = ["TECHNIQUES", "sqli", "path_traversal", "brute_force"]
