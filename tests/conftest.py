import os
import tempfile

# set at import, before any fixture of any scope runs, so no test can reach the user's real ~/.secagent
os.environ["SECAGENT_HOME"] = tempfile.mkdtemp(prefix="secagent-tests-")

# linked-repo scans look dependencies up in OSV; tests must not need the network
import httpx  # noqa: E402

from secagent.static import deps  # noqa: E402


def _offline(*a, **k):
    raise httpx.ConnectError("tests are offline")


deps._http = _offline
