"""Static checks that need no sandbox, no model and no running app, so they work on any repository.

Every check returns findings in the same shape the sandbox probes use, plus kind="static":
{playbook (rule id), label, route:"", param:"", method:"", file, line, payload:"", proof (what and why), kind}.
"""


def finding(rule, label, file, line, proof) -> dict:
    return {"playbook": rule, "label": label, "route": "", "param": "", "method": "", "file": str(file), "line": line,
            "payload": "", "proof": proof, "kind": "static"}


from . import code, deps, iac, secrets  # noqa: E402  (they import `finding` from this module)


def scan(path, osv_fetch=None) -> list[dict]:
    return secrets.scan(path) + iac.scan(path) + deps.scan(path, osv_fetch) + code.scan(path)
