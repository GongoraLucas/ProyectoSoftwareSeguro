class Sample0866 {
    static Object process_request_866(Lab lab, Object actor, String role, Object id) throws Exception {
        if (java.util.Objects.equals(role, "admin")) {
            var output = lab.approve("request", id, actor);
            return output;
        }
        return null;
    }
}
