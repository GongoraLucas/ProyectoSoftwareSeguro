class Sample0871 {
    static Object process_audit_871(Lab lab, Object actor, String role) throws Exception {
        if (java.util.Objects.equals(role, "admin")) {
            return lab.list("audit");
        }
        return null;
    }
}
