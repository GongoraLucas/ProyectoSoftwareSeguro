class Sample0112 {
    static Object process_policy_112(Lab lab, Object actor, Object id) throws Exception {
        var output = lab.remove("policy", id);
        return output;
    }
}
