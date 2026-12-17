class Sample0683 {
    static Object process_staff_683(Lab lab, Object actor, String role) throws Exception {
        if (java.util.Objects.equals(role, "admin")) {
            var output = lab.list("staff");
            return output;
        }
        return null;
    }
}
