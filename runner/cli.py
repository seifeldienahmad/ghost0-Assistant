import sys

from pipeline import Pipeline

from .session import Session


def run_cli(
    pipeline: Pipeline,
    session: Session | None = None,
    store: object | None = None,
) -> None:
    session = session or Session(pipeline)

    try:
        while True:
            try:
                user_input = input("0xdaphantom)").strip()
            except (EOFError, KeyboardInterrupt):
                break

            if user_input.lower() in {"exit", "quit", "kill"}:
                break

            if not user_input:
                continue

            stream = session.send_stream(user_input)
            pending = ""
            sys.stdout.write("\nghost0) ")
            sys.stdout.flush()
            try:
                for chunk in stream:
                    pending += chunk
                    last_boundary = max(
                        (index for index, character in enumerate(pending) if character.isspace()),
                        default=-1,
                    )
                    if last_boundary >= 0:
                        sys.stdout.write(pending[: last_boundary + 1])
                        sys.stdout.flush()
                        pending = pending[last_boundary + 1 :]
                if pending:
                    sys.stdout.write(pending)
                sys.stdout.write("\n\n")
                sys.stdout.flush()
            except KeyboardInterrupt:
                sys.stderr.write("\nResponse stream interrupted.\n")
                sys.stderr.flush()
            except Exception as error:
                sys.stderr.write(f"\nResponse stream failed: {error}\n")
                sys.stderr.flush()
            finally:
                close = getattr(stream, "close", None)
                if callable(close):
                    close()
    finally:
        pipeline.close()
        close_store = getattr(store, "close", None)
        if callable(close_store):
            close_store()