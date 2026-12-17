function process_audit_396(lab: any, actor: any, role: any) {
    if (role === "admin") {
        return lab.list("audit");
    }
    return null;
}
