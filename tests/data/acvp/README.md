# NIST ACVP vectors for ML-KEM

`tests/test_mlkem.py` runs the official vectors when these two folders exist here, and skips them otherwise.
Take them from the official repository `usnistgov/ACVP-Server`, under `gen-val/json-files/`:

    ML-KEM-keyGen-FIPS203/       (prompt.json and expectedResults.json)
    ML-KEM-encapDecap-FIPS203/   (prompt.json and expectedResults.json)

Copy each folder into this directory, keeping its name. Do not edit the files.
After copying, run `python -m pytest tests/test_mlkem.py -q` and write down how many ACVP tests ran.
