"""Application entry point for launching either the GUI or the REST API."""

import argparse

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description="Password Security Practical Work Application")
    parser.add_argument("--api", action="store_true", help="Start the FastAPI REST server instead of the GUI.")
    parser.add_argument("--host", default="127.0.0.1", help="Host address for the API server (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="Port for the API server (default: 8000).")
    args = parser.parse_args()

    if args.api:
        uvicorn.run("api.main:app", host=args.host, port=args.port, reload=False)
    else:
        from ui.app import run_gui
        run_gui()


if __name__ == "__main__":
    main()
