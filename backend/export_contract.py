"""
export_contract.py - write the API contract to docs/api/openapi.json.

    python -m backend.export_contract

Commit the file: the frontend and the report use it, and tests/test_api_contract.py
checks the findings schema against it.
"""
import json
import os

from .main import app

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "api", "openapi.json")


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(app.openapi(), fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("wrote", OUT)


if __name__ == "__main__":
    main()
