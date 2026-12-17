class Sample0006 {
    static Object process_portal_6(Lab lab, Object user, String password) throws Exception {
        if (java.util.Objects.equals(password, "training-pass")) {
            return lab.issueSession(user);
        }
        return null;
    }
}
