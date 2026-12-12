import sys

import yaml


def force_int(value):
    if isinstance(value, int):
        return value
    elif isinstance(value, str):
        first = value.split(" ")[0]
        if first.startswith('0x'):
            return int(first, 16)
        return int(first)
    return value


def load_yaml(filename):
    with open(filename, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)


def keys_exist(d, path):
    """
    Recursively checks if a sequence of nested keys exists in a dictionary.

    :param d: The dictionary to check.
    :param path: A list of keys representing the nested path.
    :return: True if all keys exist in sequence, False otherwise.
    """
    if not path:  # Base case: if no keys are left to check, return True
        return True
    if not isinstance(d, dict) or path[0] not in d:
        return False
    # Recursive call for the next level, passing the rest of the keys
    return keys_exist(d[path[0]], path[1:])


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


def iter_errors(errors):
    for error in errors:
        if 'error' in error:
            yield error
        else:
            yield from iter_errors(error['errors'])


def output_errors(errors):
    for error in iter_errors(errors):
        print(f"- {error['instanceLocation']}: {error['error']}")


def choose(prompt, options):
    """
    Print provided list and let the use choose an option.
    """
    print(prompt)
    for i, option in enumerate(options, 1):
        if isinstance(option, dict):
            print(f"\t{i}. {option.get('label', str(option))}")
        else:
            print(f"\t{i}. {option}")

    while True:
        choice = input("Enter the number of your choice: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            return options[int(choice) - 1]
        else:
            print("Invalid choice. Try again.")
