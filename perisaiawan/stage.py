"""Stage outcome handling shared by stage modules and Quick Deployment.

A stage function returns:
- a truthy value when the operation completed successfully,
- CANCELLED when the administrator declined before any change was made,
- any other falsy value (False/None) when the operation failed.

run_stage() converts that result into a process exit status so that
Quick Deployment and the menus can report the real outcome.
"""

import sys

EXIT_SUCCESS = 0
EXIT_FAILED = 1
EXIT_CANCELLED = 2


class _Cancelled:
    """Falsy marker: existing `if not result` checks keep working."""

    def __bool__(self):
        return False

    def __repr__(self):
        return "CANCELLED"


CANCELLED = _Cancelled()


def exit_code(result):
    if result is CANCELLED:
        return EXIT_CANCELLED

    return EXIT_SUCCESS if result else EXIT_FAILED


def run_stage(function, *arguments):
    try:
        result = function(*arguments)

    except (KeyboardInterrupt, EOFError):
        print("\nOperation interrupted.")
        result = False

    sys.exit(exit_code(result))


def describe(returncode):
    if returncode == EXIT_SUCCESS:
        return "completed"

    if returncode == EXIT_CANCELLED:
        return "cancelled"

    return "failed"
