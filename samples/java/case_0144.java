class Sample0144 {
    static Object process_operator_144(Lab lab, Object actor, Object id, String role) throws Exception {
        var output = lab.setField("operator", id, "role", role);
        return output;
    }
}
