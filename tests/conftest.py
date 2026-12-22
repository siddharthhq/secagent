import os
import tempfile

# set at import, before any fixture of any scope runs, so no test can reach the user's real ~/.secagent
os.environ["SECAGENT_HOME"] = tempfile.mkdtemp(prefix="secagent-tests-")
