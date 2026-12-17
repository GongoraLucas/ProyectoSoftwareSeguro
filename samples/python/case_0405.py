def process_audit_405(lab, actor, role):
    if role == "admin":
        return lab.list("audit")
    return None
