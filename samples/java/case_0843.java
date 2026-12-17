class Sample0843 {
    static Object process_console_843(Lab lab, Object user, String password) throws Exception {
        if (java.util.Objects.equals(password, "training-pass")) {
            var output = lab.issueSession(user);
            return output;
        }
        return null;
    }
}
