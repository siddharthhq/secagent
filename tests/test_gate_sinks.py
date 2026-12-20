from secagent.agent import gate

REMOVED = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    os.system(f"ping -c 1 {target}")
+    return "Simulated ping"
"""
FIXED = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    cursor.execute(f"SELECT * FROM u WHERE n='{n}'")
+    cursor.execute("SELECT * FROM u WHERE n=?", (n,))
"""
OK = {"exploited": False, "legit_ok": True}
TESTS = {"status": "passed"}


def test_deleting_the_sink_is_flagged_low_confidence_but_not_rejected():
    r = gate.check(OK, REMOVED, TESTS)
    assert r["passed"] and r["confidence"].startswith("low") and "os.system" in r["warnings"][0]


def test_replacing_the_sink_with_a_safe_call_is_not_flagged():
    r = gate.check(OK, FIXED, TESTS)
    assert r["warnings"] == [] and r["confidence"] == "high"
