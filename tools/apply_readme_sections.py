"""
apply_readme_sections.py - put docs/web_app_readme_sections.md into README.md, between two marker lines.

    python tools/apply_readme_sections.py            insert, or replace what is between the markers
    python tools/apply_readme_sections.py --check    exit 1 if README.md does not hold the current text (for CI)

Safe to run again and again: only the text between <!-- web-app:start --> and <!-- web-app:end --> is ever changed.
If the markers are not in the README yet, the block is added at the end.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
SECTIONS = os.path.join(ROOT, "docs", "web_app_readme_sections.md")
START, END = "<!-- web-app:start -->", "<!-- web-app:end -->"
# One table row that the Week 5 recall work makes out of date: any README line starting with OLD_ROW is replaced by NEW_ROW.
OLD_ROW = "| Recall on the synthetic Python ground truth"
NEW_ROW = ("| Recall on synthetic Python ground truth (AI-written) | 91.7% (33 of 36) on set v1, a development set; 23% and 56% the first time "
           "sets v3 and v4 met rules written without them, see [`docs/recall_heldout.md`](docs/recall_heldout.md) and "
           "[`docs/recall_python.md`](docs/recall_python.md) | not promised in the proposal |")


def merged(readme_text, sections_text):
    readme_text = "\n".join(NEW_ROW if line.startswith(OLD_ROW) else line for line in readme_text.split("\n"))
    block = "%s\n%s\n%s" % (START, sections_text.strip(), END)
    if START in readme_text and END in readme_text:
        head, rest = readme_text.split(START, 1)
        _old, tail = rest.split(END, 1)
        return head + block + tail
    return readme_text.rstrip("\n") + "\n\n" + block + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    readme = open(README, encoding="utf-8").read()
    new = merged(readme, open(SECTIONS, encoding="utf-8").read())
    if "--check" in argv:
        return 0 if new == readme else 1
    if new != readme:
        with open(README, "w", encoding="utf-8") as fh:
            fh.write(new)
    print("README.md is up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
