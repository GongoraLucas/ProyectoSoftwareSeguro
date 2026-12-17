function process_audit_673(lab, actor, role) {
    if (role === "admin") {
        return lab.list("audit");
    }
    return null;
}
