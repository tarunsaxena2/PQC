
import os

# Seconds an AppTest run may take. A cold start (first Streamlit/pandas/qiskit import, antivirus scanning the
# virtual environment) can take well over a minute on a slow machine; set PQC_APPTEST_TIMEOUT to change it.
APPTEST_TIMEOUT = int(os.environ.get("PQC_APPTEST_TIMEOUT", "180"))
