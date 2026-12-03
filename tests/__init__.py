import os
import tempfile

# lncrawl.config reads the data path at import time, so set it before any test imports lncrawl.
os.environ["LNCRAWL_DATA_PATH"] = tempfile.mkdtemp(prefix="lncrawl-tests-")
