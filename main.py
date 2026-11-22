from bootstrap import build_pipeline
from runner import run_cli


def main() -> None:
    pipeline = build_pipeline()
    run_cli(pipeline)


if __name__ == "__main__":
    main()