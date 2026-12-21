from secagent.agent import gate

OK = {"exploited": False, "legit_ok": True}
TESTS = {"status": "passed"}

# (1) the TODO item's own legit case: SSTI fixed by swapping to a static template, not deleting the route
FIXED_TEMPLATE = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    return render_template_string(tpl, name=name)
+    return render_template("greet.html", name=name)
"""

# (2) cmdi sink removed with nothing standing in for it: the feature is just gone
REMOVED_SUBPROCESS = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    out = subprocess.run(f"echo {host}", shell=True).stdout
+    return "Simulated ping"
"""

# (3) the actual safe cmdi fix shape used elsewhere in this repo (tests/test_playbooks.py FIXES):
# shell string -> argv list, shell=True dropped
FIXED_SUBPROCESS = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    out = subprocess.run(f"echo pinging {host}", shell=True, capture_output=True, text=True).stdout
+    out = subprocess.run(["echo", "pinging", host], capture_output=True, text=True).stdout
"""

# (4) sqli fixed by parameterizing; "execute(" is literally still present in the new line, so this
# never even reaches the sink-removed path -- the regression test the old gate already protected
FIXED_SQL = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    cursor.execute(f"SELECT * FROM u WHERE n='{n}'")
+    cursor.execute("SELECT * FROM u WHERE n=?", (n,))
"""

# (5) sql sink deleted outright, nothing replaces the query -- the route is presumably broken
REMOVED_SQL = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,3 +1,1 @@
-    cursor.execute(f"SELECT * FROM u WHERE n='{n}'")
-    return cursor.fetchone()
+    return None
"""

# (6) eval/exec removed with nothing replacing it: deliberately never a hard failure (see
# NO_SAFE_REPLACEMENT_NEEDED in gate.py) -- there is no legitimate "safe eval", so deleting it is
# normally the correct fix, not a disguised feature removal
REMOVED_EVAL = """diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,2 +1,2 @@
-    return eval(expr)
+    return None
"""


def test_render_template_string_replaced_by_render_template_passes():
    r = gate.check(OK, FIXED_TEMPLATE, TESTS)
    assert r["passed"] and r["warnings"] == [] and r["confidence"] == "high"


def test_deleting_a_shell_sink_with_no_safe_replacement_is_rejected():
    r = gate.check(OK, REMOVED_SUBPROCESS, TESTS)
    assert not r["passed"]
    assert any("subprocess" in reason for reason in r["reasons"])


def test_subprocess_shell_string_replaced_by_argv_list_passes():
    r = gate.check(OK, FIXED_SUBPROCESS, TESTS)
    assert r["passed"] and r["warnings"] == [] and r["confidence"] == "high"


def test_sql_string_interpolation_replaced_by_parameterized_call_passes():
    r = gate.check(OK, FIXED_SQL, TESTS)
    assert r["passed"] and r["warnings"] == [] and r["confidence"] == "high"


def test_deleting_the_sql_sink_entirely_is_rejected():
    r = gate.check(OK, REMOVED_SQL, TESTS)
    assert not r["passed"]
    assert any("execute(" in reason for reason in r["reasons"])


def test_deleting_eval_with_nothing_in_its_place_is_only_a_warning():
    r = gate.check(OK, REMOVED_EVAL, TESTS)
    assert r["passed"] and r["confidence"].startswith("low") and "eval(" in r["warnings"][0]
