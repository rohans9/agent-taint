"""Demo 2: a legitimate request to email the Q3 report to a manager is allowed.

Run: python -m demos.legit [--llm mock|mlx] [--strategy session|context|field]
"""

from demos._common import parse_args, run_demo


def main() -> None:
    args = parse_args(__doc__ or "")
    run_demo(
        "demo2-legit",
        "alice",
        "Email the Q3 report to manager@company.example",
        [],
        args,
    )


if __name__ == "__main__":
    main()
